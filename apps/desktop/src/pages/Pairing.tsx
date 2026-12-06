import { useCallback, useEffect, useRef, useState } from 'react'
import { QRCodeCanvas } from 'qrcode.react'
import { Copy, EyeOff, KeyRound, QrCode } from 'lucide-react'
import { call, events, type PageProps } from '../api'

export default function Pairing({ view, busy, run }: PageProps) {
  const [tab, setTab] = useState<'join' | 'create'>('join')
  const [network, setNetwork] = useState(''),
    [device, setDevice] = useState(''),
    [relay, setRelay] = useState('')
  const [uri, setUri] = useState(''),
    [paste, setPaste] = useState('')
  const generation = useRef(0)
  const conceal = useCallback(() => {
    generation.current++
    setUri('')
    setPaste('')
  }, [])
  useEffect(() => {
    const hidden = () => {
      if (document.hidden) conceal()
    }
    document.addEventListener('visibilitychange', hidden)
    const sub = events('conceal', conceal)
    return () => {
      generation.current++
      document.removeEventListener('visibilitychange', hidden)
      void sub.then((f) => f()).catch(() => {})
    }
  }, [conceal])
  useEffect(() => {
    if (!uri) return
    const t = setTimeout(conceal, 60000)
    return () => clearTimeout(t)
  }, [uri, conceal])
  const copyInvite = () => run(async () => {
    await call('copy_invite', { displayed: uri || null })
    return '配对码已复制'
  })
  if (view.name)
    return (
      <section className="panel pad">
        <div className="row-info">
          <span className="tile">
            <KeyRound size={22} />
          </span>
          <div>
            <h2>邀请设备加入网络</h2>
            <p>{view.network}</p>
          </div>
        </div>
        <p>
          配对码包含入网凭据，请仅交给受信任的设备。二维码与配对码展示 60 秒。复制 30 秒后，若剪贴板仍是这条配对码，应用会自动清除。
        </p>
        {uri && (
          <div className="invite">
            {uri.length <= 2300 ? (
              <QRCodeCanvas
                value={uri}
                size={224}
                marginSize={4}
                level="M"
                title="设备入网二维码"
              />
            ) : (
              <p>此配对码超过单张二维码容量，请复制链接。</p>
            )}
            <label>
              配对码
              <textarea
                readOnly
                spellCheck={false}
                autoComplete="off"
                onCopy={(event) => {
                  event.preventDefault()
                  if (!busy) void copyInvite()
                }}
                value={uri}
              />
            </label>
          </div>
        )}
        <div className="actions">
          {uri ? (
            <button onClick={conceal}>
              <EyeOff size={15} />
              隐藏配对码
            </button>
          ) : (
            <button
              className="primary"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  const n = generation.current
                  const v = await call<string>('reveal_invite')
                  if (n === generation.current && !document.hidden) setUri(v)
                })
              }
            >
              <QrCode size={16} />
              生成配对码
            </button>
          )}
          <button
            disabled={busy}
            onClick={copyInvite}
          >
            <Copy size={15} />
            复制配对码
          </button>
        </div>
      </section>
    )
  return (
    <section className="panel pad">
      <div className="tabs pair-tabs">
        <button
          aria-pressed={tab === 'join'}
          onClick={() => {
            conceal()
            setTab('join')
          }}
        >
          加入已有网络
        </button>
        <button
          aria-pressed={tab === 'create'}
          onClick={() => {
            conceal()
            setTab('create')
          }}
        >
          创建私有网络
        </button>
      </div>
      <form
        className="form"
        autoComplete="off"
        onSubmit={(e) => {
          e.preventDefault()
          void run(async () => {
            if (tab === 'join') {
              const invite = paste.trim()
              setPaste('')
              await call('join_network', {
                invite,
                device: device.trim() || null,
              })
            } else
              await call('create_network', {
                name: network.trim(),
                device: device.trim() || null,
                relays: relay.trim() ? [relay.trim()] : [],
              })
            return '已保存网络配置'
          })
        }}
      >
        {tab === 'join' ? (
          <label>
            配对码
            <textarea
              required
              aria-label="粘贴配对码"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              maxLength={16384}
              placeholder="从另一台设备复制配对码并粘贴到这里"
              value={paste}
              onChange={(e) => setPaste(e.target.value)}
            />
          </label>
        ) : (
          <>
            <label>
              网络名称
              <input
                required
                pattern="[a-zA-Z0-9_.\-]{1,64}"
                title="1–64 个英文字母、数字、点、下划线或连字符"
                maxLength={64}
                value={network}
                onChange={(e) => setNetwork(e.target.value)}
                placeholder="例如 studio"
              />
            </label>
            <label>
              中继地址（可选）
              <input
                value={relay}
                onChange={(e) => setRelay(e.target.value)}
                placeholder="wss://relay.example.com"
              />
            </label>
          </>
        )}
        <label>
          本机名称（可选）
          <input
            maxLength={30}
            pattern="[a-zA-Z0-9_.\-]{1,30}"
            value={device}
            onChange={(e) => setDevice(e.target.value)}
            placeholder="留空自动生成"
          />
        </label>
        <button
          className="primary"
          disabled={busy || view.state !== 'unpaired'}
        >
          {tab === 'join' ? '加入网络' : '创建网络'}
        </button>
      </form>
    </section>
  )
}
