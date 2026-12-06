import { useState } from 'react'
import {
  Activity,
  ArrowUpRight,
  Cable,
  Computer,
  Laptop,
  Network,
  Search,
  Star,
  Waypoints,
} from 'lucide-react'
import {
  call,
  clientIds,
  clients,
  linkNames,
  type Client,
  type PageProps,
  type Protocol,
} from '../api'
export default function Devices({ view, navigate, run, busy }: PageProps) {
  const [query, setQuery] = useState(''),
    [onlyStars, setOnlyStars] = useState(false)
  const [custom, setCustom] = useState(''),
    [port, setPort] = useState(''),
    [protocol, setProtocol] = useState<Protocol>('tcp')
  const [missing, setMissing] = useState<Client | null>(null)
  const devices = view.devices ?? [],
    favorites = view.favorites ?? {}
  const shown = devices.filter(
    (d) =>
      (!onlyStars || favorites[d.id]) &&
      (d.name + ' ' + d.ip + ' ' + (d.os ?? ''))
        .toLowerCase()
        .includes(query.toLowerCase()),
  )
  const launch = (device: string, client: Client) =>
    run(async () => {
      try {
        return (
          clients[client] +
          ' 已唤起 · ' +
          (await call<string>('launch_client', { device, client }))
        )
      } catch (e) {
        if (String(e).includes('客户端未安装')) setMissing(client)
        throw e
      }
    })
  return (
    <>
      <div className="metrics">
        {[
          { name: '在线设备', value: devices.length, unit: '台', icon: Laptop },
          {
            name: '直连设备',
            value: devices.filter((d) => d.link !== 'relay').length,
            unit: '台',
            icon: Waypoints,
          },
          {
            name: '本机转发',
            value: view.forwards?.length ?? 0,
            unit: '个',
            icon: Cable,
          },
        ].map(({ name, value, unit, icon: Icon }) => (
          <div className="metric" key={name}>
            <div>
              <span>{name}</span>
              <b>
                {view.state === 'up' ? value : '—'} <small>{unit}</small>
              </b>
            </div>
            <Icon size={19} />
          </div>
        ))}
      </div>
      <div className="panel">
        <div className="bar">
          <div className="tabs">
            <button
              aria-pressed={!onlyStars}
              onClick={() => setOnlyStars(false)}
            >
              全部设备
            </button>
            <button aria-pressed={onlyStars} onClick={() => setOnlyStars(true)}>
              常用设备
            </button>
          </div>
          <label className="search">
            <Search size={15} />
            <input
              aria-label="搜索设备"
              placeholder="搜索名称或 IP"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
        </div>
        {shown.length === 0 ? (
          <div className="empty">
            <span>
              <Network size={30} />
            </span>
            <h2>
              {view.state === 'unpaired'
                ? '连接你的第一台设备'
                : onlyStars
                  ? '暂无匹配的常用设备'
                  : '暂无匹配的在线设备'}
            </h2>
            <p>
              {view.state === 'unpaired'
                ? '使用配对码，让设备加入同一个私有网络。'
                : devices.length
                  ? '调整筛选条件或搜索设备名称。'
                  : '在另一台设备上加入同一网络后，设备会出现在这里。'}
            </p>
            {!devices.length && (
              <button className="secondary" onClick={() => navigate('pairing')}>
                打开配对向导
                <ArrowUpRight size={14} />
              </button>
            )}
          </div>
        ) : (
          shown.map((d) => (
            <article className="device" key={d.id}>
              <div className="device-top">
                <div className="device-icon">
                  <Computer size={23} />
                </div>
                <div className="grow">
                  <h2>{d.name}</h2>
                  <p>
                    {d.os ?? '未知系统'} <span className="dotsep">·</span>{' '}
                    <code>{d.ip}</code>
                  </p>
                </div>
                <span className={'link-badge ' + d.link}>
                  {linkNames[d.link]}
                </span>
                <button
                  className="icon"
                  disabled={busy}
                  aria-label={favorites[d.id] ? '移出常用设备' : '加入常用设备'}
                  aria-pressed={!!favorites[d.id]}
                  onClick={() =>
                    run(() =>
                      call('set_favorite', {
                        device: d.id,
                        client: favorites[d.id] ? null : 'ssh',
                      }),
                    )
                  }
                >
                  <Star
                    size={17}
                    fill={favorites[d.id] ? 'currentColor' : 'none'}
                  />
                </button>
              </div>
              <div className="quality">
                <Activity size={14} />
                <span>
                  延迟 <b>{d.latency} ms</b>
                </span>
                <span>
                  丢包 <b>{d.loss}</b>
                </span>
              </div>
              <div className="actions">
                {clientIds.map((c) => (
                  <button
                    key={c}
                    disabled={busy}
                    onClick={() => launch(d.id, c)}
                  >
                    {clients[c]}
                    <ArrowUpRight size={12} />
                  </button>
                ))}
                <button onClick={() => setCustom(custom === d.id ? '' : d.id)}>
                  自定义端口
                </button>
              </div>
              {custom === d.id && (
                <form
                  className="inline-form"
                  onSubmit={(e) => {
                    e.preventDefault()
                    void run(
                      async () =>
                        '本机转发地址 ' +
                        (await call<string>('connect_port', {
                          device: d.id,
                          port: Number(port),
                          protocol,
                        })),
                    )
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
                    远端端口
                    <input
                      type="number"
                      min="1"
                      max="65535"
                      required
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                    />
                  </label>
                  <button className="primary" disabled={busy}>
                    建立转发
                  </button>
                </form>
              )}
            </article>
          ))
        )}
      </div>
      {missing && (
        <div className="panel row">
          <span>{clients[missing]} 客户端未找到</span>
          <div className="actions">
            <button onClick={() => navigate('settings')}>设置路径</button>
            <button
              onClick={() =>
                run(() => call('download_client', { client: missing }))
              }
            >
              官方下载
              <ArrowUpRight size={13} />
            </button>
            <button onClick={() => setMissing(null)}>关闭</button>
          </div>
        </div>
      )}
    </>
  )
}
