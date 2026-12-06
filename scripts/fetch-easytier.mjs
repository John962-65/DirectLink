import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { access, chmod, lstat, mkdir, mkdtemp, readFile, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const lock = JSON.parse(await readFile(new URL('./easytier-lock.json', import.meta.url), 'utf8'));
const cache = fileURLToPath(new URL('../.directlink/easytier/', import.meta.url));

async function sha256(file) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}

async function matches(file, digest) {
  try {
    if (!(await lstat(file)).isFile()) return false;
    await access(file, constants.X_OK);
    return (await sha256(file)) === digest;
  } catch (error) {
    if (['ENOENT', 'EACCES'].includes(error.code)) return false;
    throw error;
  }
}

async function fetchSidecar(platform) {
  if (!Object.hasOwn(lock.targets, platform)) throw new Error('没有为该目标平台锁定 EasyTier 发布包');
  const target = lock.targets[platform];

  const parent = join(cache, lock.version);
  const destination = join(parent, platform);
  const files = Object.entries(target.files);
  await mkdir(destination, { recursive: true, mode: 0o700 });
  if (!(await lstat(destination)).isDirectory()) throw new Error(`缓存目录无效 ${destination}`);
  const valid = await Promise.all(files.map(([name, digest]) => matches(join(destination, name), digest)));
  if (valid.every(Boolean)) return destination;

  const stage = await mkdtemp(join(parent, '.fetch-'));
  try {
    const tag = `v${lock.version}`;
    const url = `https://github.com/EasyTier/EasyTier/releases/download/${tag}/${target.directory}-${tag}.zip`;
    const archive = join(stage, 'release.zip');
    execFileSync(process.platform === 'win32' ? 'curl.exe' : 'curl', [
      '--disable', '--fail', '--silent', '--show-error', '--location',
      '--proto', '=https', '--proto-redir', '=https', '--retry', '2',
      '--connect-timeout', '15', '--max-time', '180', '--output', archive, url,
    ], { stdio: 'inherit' });
    if ((await sha256(archive)) !== target.sha256) throw new Error('发布包 SHA-256 不符，已中止安装');

    const members = files.map(([name]) => `${target.directory}/${name}`);
    if (process.platform === 'win32') {
      execFileSync('tar.exe', ['-xf', archive, ...members], { cwd: stage });
    } else {
      execFileSync('unzip', ['-qq', archive, ...members], { cwd: stage });
    }
    for (const [name, digest] of files) {
      const source = join(stage, target.directory, name);
      await chmod(source, 0o700);
      if (!(await matches(source, digest))) throw new Error(`${name} SHA-256 不符，已中止安装`);
    }
    // All artifacts are verified before publication. Concurrent fetches install identical bytes.
    for (const [name, digest] of files) {
      const path = join(destination, name);
      if (!(await matches(path, digest))) await rename(join(stage, target.directory, name), path);
    }
    return destination;
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

try {
  const args = process.argv.slice(2);
  if (args.length && (args.length !== 2 || args[0] !== '--target')) {
    throw new Error('用法：node scripts/fetch-easytier.mjs [--target 平台-架构]');
  }
  console.log(await fetchSidecar(args[1] ?? `${process.platform}-${process.arch}`));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
