import { useState } from 'react'
import { call, type Acceleration, type AccelerationStatus, type PageProps } from '../api'

const states: Record<string, string> = {
  waiting: '等待检测', disabled: '已关闭', unavailable: '未发现可用控制器', waiting_stun: '等待 STUN 数据',
  verified: '已核实', denied: '控制器拒绝认证', unsupported: '控制器响应不兼容', unverified: '等待重新核实',
  stable: '当前 NAT 无需端口块探测', probing: '正在探测', recommended: '已找到候选端口块',
  applied: '已应用端口范围', manual: '可手动设置端口范围', inconclusive: '探测证据不足', timeout: 'STUN 应答超时',
  all_symmetric: '四个区块均观测到目的地相关映射', cone: 'Cone 映射', symmetric: 'Symmetric 映射',
  listening: '正在监听', retrying: '正在重试', mapped: 'TCP 与 UDP 已映射',
  waiting_peer: '等待在线设备', forward: '正在建立转发', connecting: '正在连接', waiting_reply: '等待对端应答',
}
const label = (value?: string) => (value && states[value]) || '等待检测'

export default function AccelerationPanel({ options, status, linux, disabled, run }: {
  options: Acceleration; status?: AccelerationStatus; linux: boolean; disabled: boolean; run: PageProps['run']
}) {
  const [draft, setDraft] = useState(options)
  const [cidrs, setCidrs] = useState(options.direct_cidrs.join('\n'))
  const toggle = (id: 'proxy_guard' | 'bind_device' | 'lan' | 'upnp' | 'pba' | 'auto_port_range', text: string) => (
    <label className="setting-line" key={id}>
      <span>{text}</span>
      <input type="checkbox" role="switch" checked={draft[id]} disabled={disabled}
        onChange={e => setDraft({ ...draft, [id]: e.target.checked })} />
    </label>
  )
  const proxy = status?.proxy
  const pba = status?.pba
  const discovery = status?.discovery
  return (
    <section className="panel pad">
      <h2>代理协同与直连</h2>
      <form className="form" onSubmit={e => {
        e.preventDefault()
        void run(async () => {
          await call('save_acceleration', { options: { ...draft, direct_cidrs: cidrs.split(/\s+/).filter(Boolean) } })
          return '加速设置已保存'
        })
      }}>
        {toggle('proxy_guard', '自动维护 Mihomo TUN 排除列表')}
        <p role="status">{label(proxy?.state)}{proxy?.controller && ' · ' + proxy.controller}
          {proxy?.tun_enabled != null && (proxy.tun_enabled ? ' · TUN 已开启' : ' · TUN 已关闭')}</p>
        {proxy?.state === 'verified' && <details>
          <summary>控制器当前排除列表（{proxy.exclusions.length}）</summary>
          <ul>{proxy.exclusions.map(v => <li key={v}><code>{v}</code></li>)}</ul>
        </details>}
        {toggle('bind_device', '绑定出站网卡')}
        <p>关闭后由系统路由选择出口，适用于 Tailscale 和副网卡上的中继。</p>
        <label>自定义直连 CIDR（每行一个）
          <textarea value={cidrs} disabled={disabled} onChange={e => setCidrs(e.target.value)} placeholder="192.0.2.0/24" />
        </label>
        {toggle('lan', '局域网广播发现')}
        {toggle('upnp', '校内加速 · 申请路由器 TCP/UDP 11010 映射')}
        {discovery && <p>局域网{discovery.lan === 'unavailable' ? '监听失败' : label(discovery.lan)} · 路由器{discovery.gateway === 'unavailable' ? '映射不可用' : label(discovery.gateway)} · 已管理 {discovery.owned_connectors} 个连接地址</p>}
        {discovery?.gateway === 'mapped' && <p>校内地址交换 · {discovery.metadata === 'verified' ? '已验证对端地址' : label(discovery.metadata)}</p>}
        {toggle('pba', 'Symmetric NAT 端口块探测')}
        {linux && draft.pba && toggle('auto_port_range', '有权限时自动调整 Linux 系统临时端口范围')}
        {pba && <div>
          <p role="status">{label(pba.state)}</p>
          {pba.blocks.length > 0 && <ul>{pba.blocks.map(b =>
            <li key={b.block}>Block {b.block} · <code>{b.first}–{b.last}</code> · {label(b.mapping)}</li>
          )}</ul>}
          {pba.command && <label>建议命令<code>{pba.command}</code></label>}
        </div>}
        <button className="secondary" disabled={disabled}>保存加速设置并应用</button>
      </form>
    </section>
  )
}
