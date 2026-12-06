import { useEffect, useState } from 'react'
import AccelerationPanel from './Acceleration'
import { ArrowUpRight } from 'lucide-react'
import {
  call,
  clientIds,
  clients,
  type Client,
  type PageProps,
  type Settings as Values,
  type Transport,
} from '../api'
export default function Settings({ view, busy, run }: PageProps) {
  const [v, set] = useState<Values | null>(null),
    [relays, setRelays] = useState(''),
    [error, setError] = useState('')
  useEffect(() => {
    let active = true
    void call<Values>('get_settings')
      .then((s) => {
        if (active) {
          set(s)
          setRelays(s.relays.join('\n'))
        }
      })
      .catch(() => {
        if (active) setError('无法读取设置')
      })
    return () => {
      active = false
    }
  }, [])
  if (!v) return <div className="panel pad">{error || '正在读取设置…'}</div>
  return (
    <>
      <section className="panel pad">
        <h2>桌面行为</h2>
        <div className="setting-line">
          <label htmlFor="auto">开机自启</label>
          <input
            id="auto"
            type="checkbox"
            role="switch"
            disabled={busy || v.autostart === null}
            checked={v.autostart === true}
            onChange={(e) => {
              const enabled = e.target.checked
              void run(async () => {
                await call('set_autostart', { enabled })
                set({ ...v, autostart: enabled })
              })
            }}
          />
        </div>
        {v.autostart === null && <p>系统暂时无法读取自启状态。</p>}
        <div className="setting-line">
          <label htmlFor="minimize">最小化或关闭窗口时收起到托盘</label>
          <input
            id="minimize"
            type="checkbox"
            role="switch"
            checked={v.minimize}
            disabled={busy}
            onChange={(e) => {
              const minimize = e.target.checked
              void run(async () => {
                const saved = await call<Values>('get_settings')
                await call('save_desktop', { minimize, paths: saved.paths })
                set({ ...v, minimize })
              })
            }}
          />
        </div>
      </section>
      <section className="panel pad">
        <h2>隧道连接</h2>
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault()
            void run(async () => {
              await call('save_transport', {
                relays: relays
                  .split('\n')
                  .map((s) => s.trim())
                  .filter(Boolean),
                transport: v.transport,
              })
              return '设置已保存，隧道正在重启'
            })
          }}
        >
          <label>
            中继地址（每行一个）
            <textarea
              value={relays}
              onChange={(e) => setRelays(e.target.value)}
              placeholder="wss://relay.example.com"
            />
          </label>
          <label>
            Zero-TUN 传输
            <select
              value={v.transport}
              onChange={(e) =>
                set({ ...v, transport: e.target.value as Transport })
              }
            >
              <option value="kcp">KCP 代理（默认）</option>
              <option value="quic">QUIC 代理</option>
              <option value="plain">原生 TCP</option>
            </select>
          </label>
          <button className="secondary" disabled={busy || !view.name}>
            保存并重启隧道
          </button>
        </form>
      </section>
      <AccelerationPanel options={v.acceleration} status={view.acceleration} linux={v.linux_port_range}
        disabled={busy || !view.name} run={run} />
      <section className="panel pad">
        <h2>外部客户端</h2>
        <p>
          留空使用自动检测。SSH 填写 ssh 可执行文件，Input Leap 填写
          input-leapc。
        </p>
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault()
            void run(async () => {
              const paths = Object.fromEntries(
                Object.entries(v.paths)
                  .map(([c, p]) => [c, p.trim()])
                  .filter(([, p]) => p),
              )
              await call('save_desktop', { minimize: v.minimize, paths })
              const saved = await call<Values>('get_settings')
              set({ ...v, paths: saved.paths, installed: saved.installed })
              return '客户端路径已保存'
            })
          }}
        >
          {clientIds.map((c: Client) => (
            <label key={c}>
              <span className="client-label">
                {clients[c]}
                <small>{v.installed[c] ? '已检测到' : '未检测到'}</small>
                {!v.installed[c] && (
                  <button
                    className="text-btn"
                    type="button"
                    onClick={() =>
                      run(() => call('download_client', { client: c }))
                    }
                  >
                    官方下载
                    <ArrowUpRight size={13} />
                  </button>
                )}
              </span>
              <input
                aria-label={clients[c] + ' 路径'}
                value={v.paths[c] ?? ''}
                onChange={(e) =>
                  set({ ...v, paths: { ...v.paths, [c]: e.target.value } })
                }
                placeholder="可执行文件的绝对路径"
              />
            </label>
          ))}
          <button className="secondary" disabled={busy}>
            保存客户端路径
          </button>
        </form>
      </section>
    </>
  )
}
