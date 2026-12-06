import { useEffect, useState } from 'react'
import { Activity, Download } from 'lucide-react'
import { controllerNames, egressNames, peerLinks, type Diagnosis, type Timing } from '../diagnostics'
import { call, clients, stateNames, type Client, type PageProps } from '../api'
function unit(value: number | null, suffix: string) {
  return value === null ? '—' : `${value} ${suffix}`
}
function Fact({ name, value }: { name: string, value: string }) {
  return <div><dt>{name}</dt><dd>{value}</dd></div>
}
function TimingView({ value }: { value: Timing | null }) {
  if (!value) return <p>无法执行此探针。</p>
  return <dl className="facts">
    <Fact name="成功 / 尝试" value={`${value.received} / ${value.sent}`} />
    <Fact name="相邻样本平均抖动" value={unit(value.jitter_ms, 'ms')} />
    <Fact name="最小 / 平均 / 最大延迟 (ms)" value={[value.min_ms, value.avg_ms, value.max_ms].map(n => n ?? '—').join(' / ')} />
  </dl>
}
export default function Diagnostics({ view, busy, run }: PageProps) {
  const [result, setResult] = useState<Diagnosis | null>(null)
  const [format, setFormat] = useState('json')
  const [testing, setTesting] = useState(false)
  const [saved, setSaved] = useState('')
  useEffect(() => {
    let active = true
    void call<Diagnosis | null>('last_diagnostics').then(value => {
      if (active && value) setResult(current => current ?? value)
    }).catch(() => {})
    return () => { active = false }
  }, [])
  const report = result?.report
  const local = report?.local
  const proxy = report?.proxy
  return (
    <>
      <div className="panel bar diagnostic-actions">
        <button className="primary" disabled={busy} onClick={() => void run(async () => {
          setTesting(true)
          try {
            setResult(await call<Diagnosis>('run_diagnostics'))
            setSaved('')
          } finally { setTesting(false) }
        })}><Activity size={16} />{testing ? '正在体检…' : '一键体检'}</button>
        <div className="actions">
          <select aria-label="报告格式" value={format} onChange={e => setFormat(e.target.value)}>
            <option value="json">JSON</option><option value="markdown">Markdown</option>
          </select>
          <button className="secondary" disabled={busy || !result} onClick={() => void run(async () => {
            if (!result) return
            const name = await call<string>('export_diagnostics', { id: result.id, format })
            setSaved(name)
          })}><Download size={16} />导出脱敏报告</button>
        </div>
      </div>
      {saved && <p className="diagnostic-saved" role="status">已保存到下载文件夹 · {saved}</p>}
      {!report && <p className="panel pad" role="status">{testing ? '正在采集网关、代理、中继与节点数据…' : '运行体检可查看四层测量结果。'}</p>}
      {report && local && proxy && <div className="diagnostic-grid" aria-busy={testing}>
        <section className="panel pad">
          <h2>第一跳与 Wi-Fi</h2>
          {local.low_band && <p className="diagnostic-warn">当前使用 2.4 GHz Wi-Fi</p>}
          {local.high_jitter && <p className="diagnostic-problem">第一跳抖动超过 50 ms</p>}
          {local.low_tx_rate && <p className="diagnostic-problem">Wi-Fi 协商发送速率低于 12 Mbps</p>}
          {local.gateway_found ? <TimingView value={local.gateway_ping} /> : <p>未找到默认网关。</p>}
          {local.wifi ? <dl className="facts">
            <Fact name="频段" value={local.wifi.band ?? '未知'} />
            <Fact name="信号" value={local.wifi.signal_dbm !== null ? unit(local.wifi.signal_dbm, 'dBm') : unit(local.wifi.signal_percent, '%')} />
            <Fact name="协商发送速率" value={unit(local.wifi.tx_mbps, 'Mbps')} />
            <Fact name="协商接收速率" value={unit(local.wifi.rx_mbps, 'Mbps')} />
          </dl> : <p>默认出口无可用 Wi-Fi 指标。</p>}
        </section>
        <section className="panel pad">
          <h2>代理与路由出口</h2>
          <p>{controllerNames[proxy.controller]}</p>
          {proxy.outbounds && <>
            <p className={proxy.outbounds.proxied > 0 ? 'diagnostic-problem' : ''}>经代理节点 · {proxy.outbounds.proxied}</p>
            <p>经 Mihomo 后 DIRECT 直出 · {proxy.outbounds.direct}</p>
            {proxy.outbounds.unknown > 0 && <p>出口未确认 · {proxy.outbounds.unknown}</p>}
          </>}
          {proxy.routes.length === 0 && <p>无可检查的中继路由。</p>}
          {proxy.routes.map(r => <p key={r.relay}>
            中继 {r.relay} · {r.egress.map(e => egressNames[e]).join('、')}
          </p>)}
        </section>
        <section className="panel pad">
          <h2>中继连通性</h2>
          {report.relays.length === 0 && <p>{report.profile === 'unavailable' ? '无法读取网络配置。' : '尚未配置中继。'}</p>}
          {report.relays.map(r => <div className="diagnostic-entry" key={r.relay}>
            <h3>中继 {r.relay} · {r.method === 'icmp' ? 'ICMP 主机回显' : 'TCP 握手'}</h3>
            {r.dns_resolved ? <TimingView value={r.timing} /> : <p>地址解析失败。</p>}
          </div>)}
        </section>
        <section className="panel pad">
          <h2>EasyTier 节点链路</h2>
          {report.tunnel === null ? <p>未取得此实例的实时节点快照。</p>
            : !report.tunnel.length ? <p>当前没有节点。</p>
            : report.tunnel.map(n => <div className="diagnostic-entry" key={n.node}>
              <h3>节点 {n.node} · {peerLinks[n.link]}</h3>
              <p>NAT {n.nat} · 延迟 {unit(n.latency_ms, 'ms')} · 丢包 {unit(n.loss_percent, '%')}</p>
            </div>)}
        </section>
      </div>}
      <section className="panel pad">
        <h2>本机隧道</h2>
        <dl className="facts">
          {[
            ['运行状态', stateNames[view.state]],
            ['虚拟地址', view.ip],
            ['TCP 白名单', view.whitelist?.tcp_ports.join(', ')],
            ['UDP 白名单', view.whitelist?.udp_ports.join(', ')],
          ].map(([n, v]) => (
            <div key={n}>
              <dt>{n}</dt>
              <dd>{v === '0' ? '全部关闭' : v || '—'}</dd>
            </div>
          ))}
        </dl>
      </section>
      <section className="panel">
        <div className="section-head">
          <h2>桌面端临时转发</h2>
          <span>{view.forwards?.length ?? 0} 个</span>
        </div>
        {view.forwards?.length ? (
          view.forwards.map((f) => (
            <div key={f.bind} className="row">
              <div>
                <h3>
                  {clients[f.service as Client] ?? '自定义端口'} ·{' '}
                  {f.protocols.join(' / ').toUpperCase()}
                </h3>
                <code>
                  {f.bind} → {f.virtual_ip}:{f.port}
                </code>
              </div>
              <button
                className="secondary"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await call('disconnect', { bind: f.bind })
                    return '已释放本机转发'
                  })
                }
              >
                释放转发
              </button>
            </div>
          ))
        ) : (
          <p className="pad">当前没有临时转发。</p>
        )}
      </section>
    </>
  )
}
