import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium } from 'playwright-core'
import { preview } from 'vite'

let server, browser, url
before(async () => {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 }, logLevel: 'error' })
  url = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ channel: 'chrome' })
})
after(async () => {
  await browser?.close()
  await server?.close()
})

async function openPage(t, proxied = 0) {
  const page = await browser.newPage()
  t.after(() => page.close())
  await page.addInitScript((proxied) => {
    const acceleration = { bind_device: false, proxy_guard: true, lan: true, pba: false,
      upnp: false, auto_port_range: false, direct_cidrs: [], stun_servers: [] }
    const snapshot = { state: 'up', name: 'test', devices: [], forwards: [] }
    const report = { local: { gateway_found: false }, relays: [], tunnel: [],
      proxy: { controller: 'checked', outbounds: { proxied, direct: 2, unknown: 1 },
        routes: [{ relay: 1, egress: ['mihomo_tun'] }] } }
    window.__TAURI_INTERNALS__ = {
      transformCallback: () => 1,
      invoke: async (name, args) => {
        switch (name) {
          case 'plugin:event|listen': return 1
          case 'snapshot': case 'refresh_snapshot': return snapshot
          case 'get_settings': return { relays: [], installed: {}, paths: {}, acceleration }
          case 'save_acceleration': window.savedOptions = args.options; return
          case 'last_diagnostics': return { id: 'test', report }
          default: throw new Error(`Unexpected command: ${name}`)
        }
      },
    }
  }, proxied)
  await page.goto(url)
  return page
}

test('settings switches keep their track width and move the thumb when checked', async t => {
  const page = await openPage(t)
  await page.getByRole('button', { name: '设置', exact: true }).click()
  const toggle = page.getByRole('switch', { name: '绑定出站网卡' })
  const geometry = () => toggle.evaluate(el => {
    const thumb = getComputedStyle(el, '::before')
    return { width: el.getBoundingClientRect().width, height: el.getBoundingClientRect().height,
      left: parseFloat(thumb.left) + new DOMMatrixReadOnly(thumb.transform === 'none' ? undefined : thumb.transform).m41,
      thumb: parseFloat(thumb.width), row: getComputedStyle(el.parentElement).display }
  })
  for (const width of [1100, 700]) {
    await page.setViewportSize({ width, height: 800 })
    await toggle.uncheck()
    const off = await geometry()
    await toggle.check()
    const on = await geometry()
    assert.deepEqual(off, { width: 35, height: 21, left: 3, thumb: 15, row: 'flex' })
    assert.deepEqual(on, { ...off, left: 17 })
    assert.equal(on.width - on.left - on.thumb, off.left)
  }
  await page.getByRole('button', { name: '保存加速设置并应用' }).click()
  await page.waitForFunction(() => window.savedOptions?.bind_device === true)
})

for (const proxied of [0, 1]) {
  test(`diagnostics highlights only the ${proxied} proxied connections`, async t => {
    const page = await openPage(t, proxied)
    await page.getByRole('button', { name: '网络诊断' }).click()
    const panel = page.locator('section').filter({ has: page.getByRole('heading', { name: '代理与路由出口' }) })
    await panel.getByText('经 Mihomo 后 DIRECT 直出 · 2').waitFor()
    await panel.getByText('出口未确认 · 1').waitFor()
    await panel.getByText('中继 1 · 经 Mihomo TUN').waitFor()
    assert.deepEqual(await panel.locator('.diagnostic-problem, .diagnostic-warn').allTextContents(),
      proxied ? ['经代理节点 · 1'] : [])
  })
}
