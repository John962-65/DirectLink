use super::*;
use serde::Deserialize;
use std::{
    ffi::c_void,
    mem::{offset_of, size_of},
    ptr::{null, null_mut},
};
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
pub fn wireless(name: &str) -> Option<Wifi> {
    let luid = luid(name)?;
    // Successful WLAN calls allocate typed OS-owned buffers. Hold each until its last borrow.
    unsafe {
        let mut guid = std::mem::zeroed();
        if ConvertInterfaceLuidToGuid(&luid, &mut guid) != 0 {
            return None;
        }
        let (mut handle, mut version) = (null_mut(), 0);
        if WlanOpenHandle(2, null(), &mut version, &mut handle) != 0 {
            return None;
        }
        let client = Wlan(handle);
        let (mut len, mut ptr) = (0, null_mut());
        if WlanQueryInterface(
            client.0,
            &guid,
            wlan_intf_opcode_current_connection,
            null(),
            &mut len,
            &mut ptr,
            null_mut(),
        ) != 0
        {
            return None;
        }
        let conn = Allocation(ptr);
        if ptr.is_null() || (len as usize) < size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            return None;
        }
        let attr = &*conn.0.cast::<WLAN_CONNECTION_ATTRIBUTES>();
        if attr.isState != wlan_interface_state_connected {
            return None;
        }
        let assoc = &attr.wlanAssociationAttributes;
        let mut wifi = Wifi {
            signal_percent: u8::try_from(assoc.wlanSignalQuality)
                .ok()
                .filter(|v| *v <= 100),
            tx_mbps: rate(f64::from(assoc.ulTxRate) / 1000.0),
            rx_mbps: rate(f64::from(assoc.ulRxRate) / 1000.0),
            ..Default::default()
        };
        let mut list = null_mut();
        if WlanGetNetworkBssList(
            client.0,
            &guid,
            &assoc.dot11Ssid,
            assoc.dot11BssType,
            attr.wlanSecurityAttributes.bSecurityEnabled,
            null(),
            &mut list,
        ) == 0
            && !list.is_null()
        {
            let _allocation = Allocation(list.cast());
            let bytes = (*list).dwTotalSize as usize;
            let count = (*list).dwNumberOfItems as usize;
            let offset = offset_of!(WLAN_BSS_LIST, wlanBssEntries);
            if count <= bytes.saturating_sub(offset) / size_of::<WLAN_BSS_ENTRY>() {
                let entries = std::slice::from_raw_parts(
                    std::ptr::addr_of!((*list).wlanBssEntries).cast::<WLAN_BSS_ENTRY>(),
                    count,
                );
                if let Some(ap) = entries
                    .iter()
                    .find(|entry| entry.dot11Bssid == assoc.dot11Bssid)
                {
                    wifi.band = band(ap.ulChCenterFrequency / 1000);
                    wifi.signal_dbm = (-150..0).contains(&ap.lRssi).then_some(ap.lRssi);
                }
            }
        }
        Some(wifi)
    }
}
