import { useCallback, useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Activity,
  Cable,
  Check,
  ChevronRight,
  CircleAlert,
  Cpu,
  Laptop,
  Network,
  PanelLeft,
  Radio,
  Settings2,
  X,
} from 'lucide-react'
import { call, events, stateNames, type Page, type Snapshot } from './api'
import Devices from './pages/Devices'
import Services from './pages/Services'
import Pairing from './pages/Pairing'
import Diagnostics from './pages/Diagnostics'
import Settings from './pages/Settings'
import logo from '../src-tauri/icons/128x128.png'
import './style.css'

const navigation = [
  { id: 'devices', name: '在线设备', icon: Laptop },
  { id: 'services', name: '本机服务', icon: Cable },
  { id: 'pairing', name: '配对入网', icon: Network },
  { id: 'diagnostics', name: '网络诊断', icon: Activity },
  { id: 'settings', name: '设置', icon: Settings2 },
] as const
const pages = {
  devices: Devices,
  services: Services,
  pairing: Pairing,
  diagnostics: Diagnostics,
  settings: Settings,
}
const subtitles: Record<Page, string> = {
  devices: '查看网络中的设备，选择服务以建立连接。',
  services: '选择其他设备可以访问的本机服务。',
  pairing: '创建私有网络，或使用另一台设备的配对码加入。',
  diagnostics: '检查本机第一跳、代理出口、中继与节点链路。',
  settings: '管理连接方式、桌面行为和外部客户端。',
}

function App() {
  const [page, navigate] = useState<Page>('devices')
  const [view, setView] = useState<Snapshot>({ state: 'loading' })
  const [notice, setNotice] = useState<{
    text: string
    error?: boolean
  } | null>(null)
  const [busy, setBusy] = useState(false)
  const running = useRef(false)
  useEffect(() => {
    let active = true
    const subs = [
      events<Snapshot>('snapshot', (e) => {
        if (active) setView(e.payload)
      }),
      events<string>('notice', (e) => {
        if (active) setNotice({ text: e.payload })
      }),
    ]
    void Promise.all(subs)
      .then(() => call<Snapshot>('snapshot'))
      .then((v) => {
        if (active) setView(v)
      })
      .catch(() => {
        if (active)
          setView({
            state: 'unavailable',
            issue: '请从 DirectLink 桌面应用打开此界面。',
          })
      })
    return () => {
      active = false
      for (const s of subs) void s.then((f) => f()).catch(() => {})
    }
  }, [])
  useEffect(() => {
    if (!notice) return
    const t = setTimeout(() => setNotice(null), 7000)
    return () => clearTimeout(t)
  }, [notice])
  const run = useCallback(async (job: () => Promise<string | void>) => {
    if (running.current) return
    running.current = true
    setBusy(true)
    try {
      const result = await job()
      if (result) setNotice({ text: result })
      setView(await call<Snapshot>('refresh_snapshot'))
    } catch (e) {
      setNotice({
        text: typeof e === 'string' ? e : '操作未完成，请检查桌面端状态。',
        error: true,
      })
    } finally {
      running.current = false
      setBusy(false)
    }
  }, [])
  const Component = pages[page]
  const selected = navigation.find((n) => n.id === page)!
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <img src={logo} alt="" />
          <span>DirectLink</span>
        </div>
        <nav aria-label="主导航">
          {navigation.map(({ id, name, icon: Icon }) => (
            <button
              key={id}
              aria-current={page === id ? 'page' : undefined}
              onClick={() => navigate(id)}
            >
              <Icon size={19} />
              <span>{name}</span>
            </button>
          ))}
        </nav>
        <div className="self">
          <span className="self-icon">
            <Cpu size={19} />
          </span>
          <div>
            <small>本机节点</small>
            <strong>{view.name || '尚未配置'}</strong>
          </div>
        </div>
      </aside>
      <main>
        <header className="top">
          <div>
            <PanelLeft size={16} />
            <span>工作空间</span>
            <ChevronRight size={13} />
            <b>{selected.name}</b>
          </div>
          <span className={'status ' + (view.state === 'up' ? 'online' : '')}>
            <i />
            {stateNames[view.state] || '状态未知'}
          </span>
        </header>
        <div className="content">
          <div className="heading">
            <div>
              <h1>{selected.name}</h1>
              <p>{subtitles[page]}</p>
            </div>
            {page === 'devices' && (
              <button className="primary" onClick={() => navigate('pairing')}>
                <Network size={16} />
                配对设备
              </button>
            )}
          </div>
          {view.issue && (
            <div className="alert" role="alert">
              <Radio size={16} />
              {view.issue}
            </div>
          )}
          <Component view={view} navigate={navigate} run={run} busy={busy} />
        </div>
      </main>
      {notice && (
        <div
          className={'toast ' + (notice.error ? 'error' : '')}
          role={notice.error ? 'alert' : 'status'}
        >
          {notice.error ? <CircleAlert size={18} /> : <Check size={18} />}
          <span>{notice.text}</span>
          <button aria-label="关闭提示" onClick={() => setNotice(null)}>
            <X size={16} />
          </button>
        </div>
      )}
    </div>
  )
}
createRoot(document.getElementById('root')!).render(<App />)
