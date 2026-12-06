import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'

export const clients = {
  rustdesk: 'RustDesk',
  ssh: 'SSH',
  rdp: 'RDP',
  vnc: 'VNC',
  'input-leap': 'Input Leap',
} as const
export type Client = keyof typeof clients
export const clientIds = Object.keys(clients) as Client[]
export type Protocol = 'tcp' | 'udp'
export type Transport = 'kcp' | 'quic' | 'plain'
export type Page =
  'devices' | 'services' | 'pairing' | 'diagnostics' | 'settings'
export interface Device {
  id: string
  name: string
  os: string | null
  ip: string
  link: 'lan' | 'p2p' | 'relay'
  latency: string
  loss: string
}
export interface Service {
  enabled: boolean
  port: number
  protocols: Protocol[]
}
export interface Forward {
  bind: string
  virtual_ip: string
  port: number
  protocols: Protocol[]
  service: string
}
export interface Acceleration {
  proxy_guard: boolean
  bind_device: boolean
  direct_cidrs: string[]
  lan: boolean
  upnp: boolean
  pba: boolean
  auto_port_range: boolean
  stun_servers: string[]
}
export interface AccelerationStatus {
  proxy: { state: string; controller: string | null; tun_enabled: boolean | null; exclusions: string[] }
  pba: { state: string; udp_nat_type: number | null; blocks: {block: number; first: number; last: number; mapping: string}[]; command: string | null }
  discovery: { lan: string; gateway: string; owned_connectors: number; metadata: string }
}
export interface Snapshot {
  acceleration?: AccelerationStatus
  state: string
  name?: string
  ip?: string
  network?: string
  issue?: string
  devices?: Device[]
  forwards?: Forward[]
  services?: Record<string, Service>
  favorites?: Record<string, Client>
  whitelist?: { tcp_ports: string[]; udp_ports: string[] }
}
export interface Settings {
  acceleration: Acceleration
  linux_port_range: boolean
  minimize: boolean
  paths: Partial<Record<Client, string>>
  installed: Record<Client, boolean>
  autostart: boolean | null
  relays: string[]
  transport: Transport
}
export const call = <T = void>(name: string, args?: Record<string, unknown>) =>
  invoke<T>(name, args)
export const events = listen
export const linkNames = { lan: '局域网直连', p2p: 'P2P 直连', relay: '中转' }
export const stateNames: Record<string, string> = {
  up: '隧道在线',
  starting: '正在启动',
  down: '隧道离线',
  unavailable: '隧道不可用',
  loading: '正在读取',
  unpaired: '尚未入网',
}
export interface PageProps {
  view: Snapshot
  navigate: (page: Page) => void
  run: (job: () => Promise<string | void>) => Promise<void>
  busy: boolean
}
