import { execFileSync } from 'node:child_process'
import {
  chmod,
  copyFile,
  mkdir,
  readFile,
  readdir,
  unlink,
} from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'

const root = new URL('../../../', import.meta.url)
const lock = JSON.parse(
  await readFile(new URL('scripts/easytier-lock.json', root), 'utf8'),
)
const triple = process.env.TAURI_ENV_TARGET_TRIPLE
const arch = triple
  ? { x86_64: 'x64', aarch64: 'arm64' }[triple.split('-')[0]]
  : process.arch
const os = triple
  ? Object.entries({ windows: 'win32', darwin: 'darwin', linux: 'linux' }).find(
      ([part]) => triple.split('-').includes(part),
    )?.[1]
  : process.platform
const platform = os + '-' + arch
if (!Object.hasOwn(lock.targets, platform))
  throw new Error('此构建目标缺少已锁定的 EasyTier 组件')
const source = execFileSync(
  process.execPath,
  [
    fileURLToPath(new URL('scripts/fetch-easytier.mjs', root)),
    '--target',
    platform,
  ],
  { encoding: 'utf8' },
).trim()
const dest = fileURLToPath(new URL('../src-tauri/resources/', import.meta.url))
await mkdir(dest, { recursive: true })
// Npcap has its own redistribution license. Local developer runs can use the
// verified DLL. Public bundles use the user-installed Windows runtime.
const developerRun = process.argv.slice(2).includes('--development')
const files = Object.keys(lock.targets[platform].files).filter(
  (name) => developerRun || name !== 'Packet.dll',
)
const publicFiles = [
  'THIRD_PARTY_NOTICES.md',
  'EasyTier-LICENSE.txt',
  'GPL-3.0.txt',
]
const allBinaries = new Set(
  Object.values(lock.targets).flatMap((t) => Object.keys(t.files)),
)
for (const entry of await readdir(dest, { withFileTypes: true })) {
  if (!entry.isFile()) throw new Error('Sidecar 资源目录中存在未识别的内容')
  if (publicFiles.includes(entry.name) || files.includes(entry.name)) continue
  if (!allBinaries.has(entry.name))
    throw new Error('Sidecar 资源目录中存在未识别的文件')
  await unlink(join(dest, entry.name))
}
for (const name of files) {
  await copyFile(join(source, name), join(dest, name))
  if (process.platform !== 'win32') await chmod(join(dest, name), 0o755)
}
