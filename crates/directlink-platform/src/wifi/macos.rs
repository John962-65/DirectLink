use super::*;
use objc2_core_wlan::{CWChannelBand, CWWiFiClient};
use objc2_foundation::NSString;

fn field<'a>(route: &'a str, name: &str) -> Option<&'a str> {
    route
        .lines()
        .filter_map(|l| l.trim().split_once(':'))
        .find_map(|(k, v)| (k == name).then(|| v.trim()))
}
pub fn default_gateway() -> Option<Gateway> {
    ["-inet", "-inet6"].iter().find_map(|family| {
        let r = output("/sbin/route", &["-n", "get", family, "default"])?;
        Some(Gateway {
            ip: field(&r, "gateway")?.split('%').next()?.parse().ok()?,
            interface: field(&r, "interface")?.to_owned(),
        })
    })
}
pub fn route_interface(ip: IpAddr) -> Option<String> {
    let r = output(
        "/sbin/route",
        &[
            "-n",
            "get",
            if ip.is_ipv4() { "-inet" } else { "-inet6" },
            &ip.to_string(),
        ],
    )?;
    Some(field(&r, "interface")?.to_owned())
}
pub fn wireless(name: &str) -> Option<Wifi> {
    // CoreWLAN returns retained objects. Only inspect the interface carrying the default gateway.
    objc2::rc::autoreleasepool(|_| unsafe {
        let iface =
            CWWiFiClient::sharedWiFiClient().interfaceWithName(Some(&NSString::from_str(name)))?;
        let channel = iface.wlanChannel()?;
        let band = match channel.channelBand() {
            CWChannelBand::Band2GHz => Some(Band::Ghz24),
            CWChannelBand::Band5GHz => Some(Band::Ghz5),
            CWChannelBand::Band6GHz => Some(Band::Ghz6),
            _ => None,
        };
        let rssi = iface.rssiValue() as i32;
        Some(Wifi {
            band,
            signal_dbm: (-150..0).contains(&rssi).then_some(rssi),
            tx_mbps: rate(iface.transmitRate()),
            ..Default::default()
        })
    })
}
