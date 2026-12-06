# M2 桌面端与验收记录

2026-12-06，Ubuntu 22.04 x86_64。桌面端使用 Tauri v2、React 19、TypeScript 和 Tailwind CSS v4。五个页面为在线设备、本机服务、配对入网、隧道状态和设置。主窗口与系统托盘共用 Rust 守护进程及客户端启动器。

## 使用

1. 在一台设备的配对页创建网络。跨公网连接可填写自建中继地址。在另一台设备粘贴配对码后加入。同一台设备也可直接使用现有的 M1 配置。
2. 在接收端的本机服务页开启所需服务，并运行对应的服务端。自定义服务按端口和协议分别添加，初始关闭。
3. 在主控端选在线设备并点击客户端名称。SSH 将主机密钥与远端实例 UUID 关联，动态本机端口变化后仍可核对同一台主机。自定义端口返回可直接使用的回环地址，隧道状态页可查看并释放转发。
4. 将设备标为常用后即可从托盘连接。初始使用 SSH，之后记住该常用设备最近一次成功唤起的客户端。设置支持覆盖具体客户端路径。macOS 的 RustDesk、RDP 和 VNC 也支持应用包路径。
5. 撤销服务暴露仅拒绝新连接。立即终止已有会话时，点击「强制断开现有会话（重启隧道）」并确认。该操作作用于整个本机隧道，包括共享该守护进程的 CLI 转发。

桌面端启动时优先附接同一配置目录中运行的守护进程。桌面端拥有的 Sidecar 随应用退出并被回收。附接独立守护进程时，每个桌面实例使用自己的锁与转发池，退出后 CLI 建立的转发继续运行。托盘的「退出 DirectLink」始终结束应用。设置中的最小化选项同时控制窗口最小化和关闭行为。

桌面入网凭据使用系统 Keyring。普通设置与含密钥的临时 Sidecar 配置沿用 M1 的私有目录权限。二维码在本机生成。离开配对页、隐藏窗口或显示约一分钟后会收起配对码。主动复制的配对码会在约一分钟后或正常退出时与当前剪贴板比对，匹配时清除。系统剪贴板历史或跨设备同步可能保留副本。

## 构建

在项目根目录执行。Linux 构建机需要 GTK 3、WebKitGTK 4.1、librsvg 及 AppIndicator 开发包。本次使用 Node 24、pnpm 10 和 Rust 1.100.1。桌面端的 Tauri CLI 在 pnpm 锁文件中固定。

```sh
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop typecheck
pnpm --dir apps/desktop build
cargo test --workspace
cargo clippy --workspace -- -D warnings
pnpm --dir apps/desktop tauri build
```

开发入口为 `pnpm --dir apps/desktop tauri dev`。Tauri 构建钩子会按目标架构从 EasyTier 2.6.4 的校验缓存准备资源。Linux 配置生成 Debian 包，Windows 配置生成 NSIS 安装器，macOS 配置生成应用包和 DMG。本轮生成的 Linux 安装包位于 `target/release/bundle/deb/DirectLink_0.1.0_amd64.deb`。

## 验证结果

| 检查 | 结果 |
| --- | --- |
| 前端 typecheck 与 Vite 生产构建 | 通过 |
| `cargo test --workspace` | 21 项通过，0 失败。核心库 15 项，平台库 3 项，中继复用器 3 项 |
| `cargo clippy --workspace -- -D warnings` 及 `cargo fmt --all -- --check` | 通过 |
| 整个工作区含桌面端的 `cargo check --workspace --target <triple>` | `x86_64-unknown-linux-gnu`、`x86_64-pc-windows-gnu`、`x86_64-apple-darwin` 通过。Linux 构建机使用 MinGW 和 Clang 14 的目标工具 |
| Linux Tauri release build | 生成约 16.5 MiB 的 Debian 包。解包后的两个可执行 Sidecar 的 SHA-256 均与版本清单一致。包内排除了实例配置、控制令牌和凭据文件 |
| 资源按目标准备 | 实际切换三个 x86_64 目标，各自的文件集合及文件摘要均符合锁定清单，Windows 包含 Packet.dll |

运行验证使用独立的 Linux 网络、PID 和挂载命名空间、Xvfb、私有 D-Bus 与测试专用 Secret Service。WebKitWebDriver 从解包后的应用启动 GUI。所有进程清理均按测试持有的子进程句柄、PID 或实例身份完成。

- 配对向导实际创建网络、显示本地二维码并复制邀请。新的桌面实例粘贴配对码后加入网络。设备页显示远端 Linux 标识、链路与质量读数。
- 点击 SSH 后通过真实 OpenSSH 客户端完成公钥认证并建立 Shell。点击 RustDesk、RDP、VNC 和 Input Leap 均观察到对应原生客户端连接远端测试监听端口。无效覆盖路径触发安装提示和官方下载入口。
- 自定义 TCP 与 UDP 转发均完成数据回显。接收端新增的自定义 TCP 服务初始关闭，开启后仅 TCP 白名单增加该端口。RustDesk 开关同时更新 TCP 和 UDP 白名单。
- 撤销暴露后，接收端仍可通过既有 TCP 连接回显，新连接无法回显。强制重启后，原 Sidecar PID 被回收，既有会话终止，桌面转发列表清空。
- 实测开机自启的系统注册与取消、客户端路径保存、中继地址和 QUIC 设置生效。托盘常用设备实际唤起 SSH，窗口最小化、关闭收起、托盘恢复与退出均通过。
- 对同一设备、同一服务同时建立 CLI 与 GUI 转发。关闭附接的 GUI 后，其端口停止监听，CLI 原有 Sidecar 与转发仍能完成回显。独占模式退出后，测试实例的 Sidecar、控制文件、会话锁及临时目录已清理。
- 在本次实例的进程参数、应用测试日志和普通设置文件中检索生成的配对码与密钥，均未命中。测试报告只记录检查结果。

## 遗留验证

Windows、macOS 的原生窗口与托盘交互、系统钥匙串授权、Terminal 自动化、第三方客户端版本差异及签名安装仍需真机验收。Linux 的 RustDesk、RDP、VNC、Input Leap 已验证客户端唤起与链路到达，完整图形会话和键鼠输入仍需真实服务端验证。

旧节点或超过 30 个字符的旧设备名称可能显示「未知系统」。单张二维码有容量限制，较长的配对码可通过复制粘贴传递。M2 采用 ADR-001 的 Zero-TUN。隧道状态页提供当前状态、实际白名单与转发，特权 Kernel TUN 配置和分层网络体检分别属于 M3、M4。

## 本轮变更文件清单

下表中的文件名均相对于同一行的目录。仓库尚无基线提交，清单按本轮实际写入的源文件和构建配置整理。

| 目录 | 文件 |
| --- | --- |
| 项目根 | `.gitignore`、`Cargo.toml`、`Cargo.lock` |
| `scripts/` | `fetch-easytier.mjs` |
| `crates/directlink-core/src/` | `config.rs`、`daemon.rs`、`desktop_session.rs`、`devices.rs`、`easytier_cli.rs`、`forwarder.rs`、`lib.rs`、`sidecar.rs` |
| `crates/directlink-platform/` | `Cargo.toml`、`src/lib.rs` |
| `crates/directlink-platform/src/launcher/` | `mod.rs`、`windows.rs`、`macos.rs`、`linux.rs` |
| `apps/desktop/` | `index.html`、`package.json`、`pnpm-lock.yaml`、`tsconfig.json`、`vite.config.ts`、`scripts/stage-sidecars.mjs` |
| `apps/desktop/src/` | `main.tsx`、`api.ts`、`style.css` |
| `apps/desktop/src/pages/` | `Devices.tsx`、`Services.tsx`、`Pairing.tsx`、`Settings.tsx`、`Diagnostics.tsx` |
| `apps/desktop/src-tauri/` | `Cargo.toml`、`build.rs`、`tauri.conf.json`、`tauri.windows.conf.json`、`tauri.macos.conf.json` |
| `apps/desktop/src-tauri/src/` | `main.rs`、`commands.rs`、`desktop.rs`、`tray.rs` |
| `apps/desktop/src-tauri/icons/` | `32x32.png`、`128x128.png`、`icon.ico`、`icon.icns` |
| `apps/desktop/src-tauri/resources/` | `THIRD_PARTY_NOTICES.md`、`EasyTier-LICENSE.txt`、`GPL-3.0.txt` |
| `docs/` | `M2-DESKTOP.md` |
