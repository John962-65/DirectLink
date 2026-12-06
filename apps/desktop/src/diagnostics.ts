export interface Timing {
  sent: number
  received: number
  min_ms: number | null
  avg_ms: number | null
  max_ms: number | null
  jitter_ms: number | null
}
interface Wifi {
  band: '2.4 GHz' | '5 GHz' | '6 GHz' | null
  signal_dbm: number | null
  signal_percent: number | null
  tx_mbps: number | null
  rx_mbps: number | null
}
export const egressNames = {
  mihomo_tun: '经 Mihomo TUN',
  tunnel_interface: '经疑似隧道接口',
  default_interface: '经默认网关接口',
  other_interface: '经其他接口',
  unavailable: '出口未知',
} as const
export const controllerNames = {
  checked: '已读取连接快照',
  unavailable: '未发现可用控制器',
  denied: '控制器拒绝认证',
  unsupported: '无法解析控制器响应',
} as const
export const peerLinks = { local: '本机', p2p: 'P2P 直连', relay: '中转', unknown: '未知' } as const
export interface Diagnosis {
  id: string
  report: {
    profile: 'loaded' | 'unpaired' | 'unavailable'
    local: { gateway_found: boolean; gateway_ping: Timing | null; wifi: Wifi | null
      low_band: boolean; high_jitter: boolean; low_tx_rate: boolean }
    proxy: { controller: keyof typeof controllerNames; matching_connections: number | null
      outbounds: { direct: number; proxied: number; unknown: number } | null
      routes: { relay: number; egress: (keyof typeof egressNames)[] }[] }
    relays: { relay: number; method: 'tcp_connect' | 'icmp'; dns_resolved: boolean; timing: Timing | null }[]
    tunnel: { node: number; link: keyof typeof peerLinks; nat: string; latency_ms: number | null; loss_percent: number | null }[] | null
  }
}
