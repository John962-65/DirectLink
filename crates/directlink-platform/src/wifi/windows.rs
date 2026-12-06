use super::*;
use serde::Deserialize;
use std::{
    ffi::c_void,
    mem::{offset_of, size_of},
    ptr::{null, null_mut},
};
use windows_sys::core::GUID;
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, ConvertInterfaceLuidToIndex,
        },
        Ndis::NET_LUID_LH,
        WiFi::*,
    },
};

fn powershell(script: &str) -> Command {
    command("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command",
        &format!("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);$ErrorActionPreference='Stop';{script}")])
}
fn query(script: &str) -> Option<Zeroizing<String>> {
    let (code, data) = capture(&mut powershell(script), Duration::from_secs(5))?;
    (code == 0).then_some(data)
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WinRoute {
    next_hop: String,
    interface_alias: String,
}
pub fn default_gateway() -> Option<Gateway> {
    let data = query(
        r#"
        $routes = Get-NetRoute -PolicyStore ActiveStore | Where-Object {
            ($_.DestinationPrefix -in '0.0.0.0/0','::/0') -and ($_.NextHop -notin '0.0.0.0','::')
        }
        $routes | Sort-Object @{Expression={$_.AddressFamily -ne 'IPv4'}},@{Expression={$_.RouteMetric + $_.InterfaceMetric}} |
            Select-Object -First 1 -Property NextHop, InterfaceAlias | ConvertTo-Json -Compress
    "#,
    )?;
    let r: WinRoute = serde_json::from_str(&data).ok()?;
    Some(Gateway {
        ip: r.next_hop.split('%').next()?.parse().ok()?,
        interface: r.interface_alias,
    })
}
pub fn route_interface(ip: IpAddr) -> Option<String> {
    let data = query(&format!(
        "(Find-NetRoute -RemoteIPAddress '{ip}' | Select-Object -First 1).InterfaceAlias"
    ))?;
    let iface = data.trim();
    (!iface.is_empty()).then(|| iface.to_owned())
}
fn luid(name: &str) -> Option<NET_LUID_LH> {
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH { Value: 0 };
    (unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } == 0).then_some(luid)
}
pub(super) fn ping(ip: IpAddr, interface: Option<&str>, count: u8) -> Option<Vec<f64>> {
    let mut dst = ip.to_string();
    if matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local()) {
        let mut index = 0;
        if unsafe { ConvertInterfaceLuidToIndex(&luid(interface?)?, &mut index) } != 0 {
            return None;
        }
        dst = format!("{ip}%{index}");
    }
    // Both arguments are numeric. Managed ICMP avoids localized ping.exe output.
    let script = format!(
        r#"
        $p = New-Object System.Net.NetworkInformation.Ping
        $attempts = 0
        try {{
            for ($i = 0; $i -lt {count}; $i++) {{
                try {{
                    $reply = $p.Send('{dst}', 900)
                    $attempts++
                    if ($reply.Status -eq 'Success') {{ $reply.RoundtripTime }}
                }} catch [System.Net.NetworkInformation.PingException] {{}}
                if ($i + 1 -lt {count}) {{ Start-Sleep -Milliseconds 300 }}
            }}
        }} finally {{ $p.Dispose() }}
        if ($attempts -eq 0) {{ exit 1 }}
    "#
    );
    let (code, data) = capture(&mut powershell(&script), Duration::from_secs(18))?;
    (code == 0).then(|| {
        data.lines()
            .filter_map(|s| s.trim().parse::<u32>().ok().map(f64::from))
            .collect()
    })
}

struct Wlan(HANDLE);
impl Drop for Wlan {
    fn drop(&mut self) {
        unsafe {
            WlanCloseHandle(self.0, null());
        }
    }
}
struct Allocation(*mut c_void);
impl Drop for Allocation {
    fn drop(&mut self) {
        unsafe {
            WlanFreeMemory(self.0);
        }
    }
}
// The SDK's Windows 11 24H2 wlanapi.h adds these after the opcodes in
// windows-sys 0.59. Older WLAN services return ERROR_NOT_SUPPORTED.
const REALTIME_CONNECTION_QUALITY: WLAN_INTF_OPCODE = 19;
#[repr(C)]
struct QualityHeader {
    phy_type: i32,
    link_quality: u32,
    rx_rate: u32,
    tx_rate: u32,
    is_mlo: i32,
    num_links: u32,
}
#[repr(C)]
struct QualityLink {
    id: u8,
    frequency: u32,
    bandwidth: u32,
    rssi: i32,
    rate_set: WLAN_RATE_SET,
}
impl Wlan {
    fn query(&self, guid: &GUID, opcode: WLAN_INTF_OPCODE) -> Option<(Allocation, usize)> {
        let (mut len, mut ptr) = (0, null_mut());
        if unsafe {
            WlanQueryInterface(self.0, guid, opcode, null(), &mut len, &mut ptr, null_mut())
        } != 0
            || ptr.is_null()
        {
            return None;
        }
        Some((Allocation(ptr), len as usize))
    }
    fn scalar(&self, guid: &GUID, opcode: WLAN_INTF_OPCODE) -> Option<i32> {
        let (data, len) = self.query(guid, opcode)?;
        (len == size_of::<i32>()).then(|| unsafe { *data.0.cast::<i32>() })
    }
    fn realtime(&self, guid: &GUID) -> Option<Wifi> {
        let (data, len) = self.query(guid, REALTIME_CONNECTION_QUALITY)?;
        let offset = size_of::<QualityHeader>();
        if len < offset {
            return None;
        }
        let header = unsafe { &*data.0.cast::<QualityHeader>() };
        let count = header.num_links as usize;
        if count > (len - offset) / size_of::<QualityLink>() {
            return None;
        }
        let links = unsafe {
            std::slice::from_raw_parts(data.0.byte_add(offset).cast::<QualityLink>(), count)
        };
        let mut wifi = link_metrics(header.link_quality, header.tx_rate, header.rx_rate);
        if let Some(link) = links.iter().max_by_key(|link| valid_rssi(link.rssi)) {
            // The SDK member is named Mhz, while its documentation specifies kHz.
            wifi.band = band(link.frequency).or_else(|| band(link.frequency / 1000));
            wifi.signal_dbm = valid_rssi(link.rssi);
        }
        Some(wifi)
    }
    fn associated(&self, guid: &GUID) -> Option<Wifi> {
        let (data, len) = self.query(guid, wlan_intf_opcode_current_connection)?;
        if len < size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            return None;
        }
        let attr = unsafe { &*data.0.cast::<WLAN_CONNECTION_ATTRIBUTES>() };
        if attr.isState != wlan_interface_state_connected {
            return None;
        }
        let assoc = &attr.wlanAssociationAttributes;
        let mut wifi = link_metrics(assoc.wlanSignalQuality, assoc.ulTxRate, assoc.ulRxRate);
        let mut list = null_mut();
        if unsafe {
            WlanGetNetworkBssList(
                self.0,
                guid,
                &assoc.dot11Ssid,
                assoc.dot11BssType,
                attr.wlanSecurityAttributes.bSecurityEnabled,
                null(),
                &mut list,
            )
        } == 0
            && !list.is_null()
        {
            let _allocation = Allocation(list.cast());
            let bytes = unsafe { (*list).dwTotalSize as usize };
            let count = unsafe { (*list).dwNumberOfItems as usize };
            let offset = offset_of!(WLAN_BSS_LIST, wlanBssEntries);
            if bytes >= offset && count <= (bytes - offset) / size_of::<WLAN_BSS_ENTRY>() {
                let entries = unsafe {
                    std::slice::from_raw_parts(
                        std::ptr::addr_of!((*list).wlanBssEntries).cast::<WLAN_BSS_ENTRY>(),
                        count,
                    )
                };
                if let Some(ap) = entries.iter().find(|e| e.dot11Bssid == assoc.dot11Bssid) {
                    wifi.band = band(ap.ulChCenterFrequency / 1000);
                    wifi.signal_dbm = valid_rssi(ap.lRssi);
                }
            }
        }
        Some(wifi)
    }
}

fn link_metrics(quality: u32, tx: u32, rx: u32) -> Wifi {
    Wifi {
        signal_percent: u8::try_from(quality).ok().filter(|v| *v <= 100),
        tx_mbps: rate(f64::from(tx) / 1000.0),
        rx_mbps: rate(f64::from(rx) / 1000.0),
        ..Wifi::default()
    }
}
fn valid_rssi(value: i32) -> Option<i32> {
    (-150..0).contains(&value).then_some(value)
}
fn channel_band(channel: i32) -> Option<Band> {
    match channel {
        1..=14 => Some(Band::Ghz24),
        36..=64 | 100..=144 if channel % 4 == 0 => Some(Band::Ghz5),
        149..=177 if (channel - 149) % 4 == 0 => Some(Band::Ghz5),
        _ => None,
    }
}
fn fill_radio(
    wifi: &mut Wifi,
    channel: impl FnOnce() -> Option<i32>,
    rssi: impl FnOnce() -> Option<i32>,
) {
    wifi.band = wifi.band.or_else(|| channel().and_then(channel_band));
    wifi.signal_dbm = wifi.signal_dbm.or_else(|| rssi().and_then(valid_rssi));
}
pub fn wireless(name: &str) -> Option<Wifi> {
    let luid = luid(name)?;
    let mut guid = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } != 0 {
        return None;
    }
    let (mut handle, mut version) = (null_mut(), 0);
    if unsafe { WlanOpenHandle(2, null(), &mut version, &mut handle) } != 0 {
        return None;
    }
    let client = Wlan(handle);
    if client.scalar(&guid, wlan_intf_opcode_interface_state)
        != Some(wlan_interface_state_connected)
    {
        return None;
    }
    // Realtime quality is location-independent and disambiguates 6 GHz even
    // when its channel number overlaps the older bands.
    let mut wifi = client
        .realtime(&guid)
        .or_else(|| client.associated(&guid))
        .unwrap_or_default();
    fill_radio(
        &mut wifi,
        || client.scalar(&guid, wlan_intf_opcode_channel_number),
        || client.scalar(&guid, wlan_intf_opcode_rssi),
    );
    Some(wifi)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn channel_inference_uses_valid_primary_channels_only() {
        for ch in [1, 6, 11, 14] {
            assert!(channel_band(ch) == Some(Band::Ghz24));
        }
        for ch in [36, 48, 100, 144, 149, 165, 177] {
            assert!(channel_band(ch) == Some(Band::Ghz5));
        }
        for ch in [0, 15, 68, 99, 150, 255] {
            assert!(channel_band(ch).is_none());
        }
    }
    #[test]
    fn missing_bss_uses_channel_and_measured_rssi_independently() {
        let mut wifi = link_metrics(78, 866_000, 433_000);
        fill_radio(&mut wifi, || Some(36), || Some(-59));
        assert!(wifi.band == Some(Band::Ghz5));
        assert_eq!(
            (
                wifi.signal_dbm,
                wifi.signal_percent,
                wifi.tx_mbps,
                wifi.rx_mbps
            ),
            (Some(-59), Some(78), Some(866.0), Some(433.0))
        );
        wifi.band = band(5955);
        wifi.signal_dbm = None;
        fill_radio(
            &mut wifi,
            || panic!("already have exact 6 GHz band"),
            || Some(0),
        );
        assert!(wifi.band == Some(Band::Ghz6) && wifi.signal_dbm.is_none());
        fill_radio(&mut wifi, || None, || Some(-70));
        fill_radio(&mut wifi, || None, || panic!("already have measured RSSI"));
        assert_eq!(wifi.signal_dbm, Some(-70));
        let mut denied = Wifi::default();
        fill_radio(&mut denied, || None, || None);
        assert!(denied.band.is_none() && denied.signal_dbm.is_none());
    }
}
