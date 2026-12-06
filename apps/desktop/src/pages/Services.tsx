import { useState } from 'react'
import { Cable, RotateCcw } from 'lucide-react'
import {
  call,
  clients,
  type Client,
  type PageProps,
  type Protocol,
} from '../api'
export default function Services({ view, busy, run, navigate }: PageProps) {
  const [confirm, setConfirm] = useState(false),
    [revoked, setRevoked] = useState(false)
  const [port, setPort] = useState('')
  const [protocol, setProtocol] = useState<Protocol>('tcp')
  if (!view.services)
    return (
      <div className="empty panel">
        <h2>尚无本机服务配置</h2>
        <button className="secondary" onClick={() => navigate('pairing')}>
          打开配对向导
        </button>
      </div>
    )
  return (
    <>
      <section className="panel">
        <div className="section-head">
          <h2>本机白名单</h2>
          <span>
            {Object.values(view.services).filter((v) => v.enabled).length}{' '}
            项已开放
          </span>
        </div>
        {Object.entries(view.services).map(([id, s]) => (
          <div className="row" key={id}>
            <div className="row-info">
              <span className="tile">
                <Cable size={18} />
              </span>
              <div>
                <h3>{clients[id as Client] ?? id}</h3>
                <code>
                  {s.port} · {s.protocols.join(' / ').toUpperCase()}
                </code>
              </div>
            </div>
            <div className="actions">
              {id === 'custom-' + s.protocols[0] + '-' + s.port &&
                !s.enabled && (
                  <button
                    disabled={busy}
                    aria-label={'移除 ' + id}
                    onClick={() =>
                      run(() =>
                        call('custom_service', {
                          port: s.port,
                          protocol: s.protocols[0],
                          present: false,
                        }),
                      )
                    }
                  >
                    移除
                  </button>
                )}
              <label className="switch-label">
                <span>{s.enabled ? '已开放' : '已关闭'}</span>
                <input
                  type="checkbox"
                  role="switch"
                  aria-label={clients[id as Client] ?? id}
                  checked={s.enabled}
                  disabled={busy}
                  onChange={(e) => {
                    const enabled = e.target.checked
                    void run(async () => {
                      await call('set_exposure', { service: id, enabled })
                      setRevoked(!enabled)
                      return enabled ? '服务已开放' : '已撤销暴露，仅拒绝新连接'
                    })
                  }}
                />
              </label>
            </div>
          </div>
        ))}
      </section>
      <section className="panel pad">
        <h2>自定义服务</h2>
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault()
            void run(async () => {
              await call('custom_service', {
                port: Number(port),
                protocol,
                present: true,
              })
              setPort('')
              return '已添加自定义服务，开启开关后生效'
            })
          }}
        >
          <label>
            协议
            <select
              value={protocol}
              onChange={(e) => setProtocol(e.target.value as Protocol)}
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </label>
          <label>
            本机端口
            <input
              required
              type="number"
              min="1"
              max="65535"
              value={port}
              onChange={(e) => setPort(e.target.value)}
            />
          </label>
          <button className="secondary" disabled={busy}>
            添加服务
          </button>
        </form>
      </section>
      <section className="panel pad">
        <h2>现有会话</h2>
        <p className={revoked ? 'emphasis' : ''}>
          撤销暴露时仅拒绝新连接。重启隧道会断开本机全部现有会话，并清除临时转发。
        </p>
        {confirm ? (
          <div className="actions">
            <button
              className="danger"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await call('restart_tunnel')
                  setConfirm(false)
                  return '已断开现有会话，隧道正在重启'
                })
              }
            >
              确认重启隧道
            </button>
            <button onClick={() => setConfirm(false)}>取消</button>
          </div>
        ) : (
          <button
            className="secondary"
            disabled={busy || view.state !== 'up'}
            onClick={() => setConfirm(true)}
          >
            <RotateCcw size={15} />
            强制断开现有会话（重启隧道）
          </button>
        )}
      </section>
    </>
  )
}
