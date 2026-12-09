# DirectLink

DirectLink 将你自己的 Windows、macOS 和 Linux 设备加入同一个私有网络。在设备列表选择服务，即可用已安装的 SSH、RDP、VNC、RustDesk 或 Input Leap 客户端连接。接收端按服务开放 TCP/UDP 端口，默认全部关闭。桌面端和无头守护进程使用同一个 Rust 引擎。

DirectLink connects your Windows, macOS and Linux devices on a private network. Select a service to launch an installed client through a temporary loopback port. Each receiving device controls its TCP and UDP allowlists. All services start closed. The desktop and headless clients share the same Rust engine.

## 安装与配对 / Installation and pairing

1. 从项目的 GitHub Releases 选择 Windows MSI/EXE、macOS DMG 或 Linux DEB/AppImage，按随版本提供的 `SHA256SUMS.txt` 校验下载。Windows 请先安装 Npcap 并启用 WinPcap API 兼容模式，让锁定版 EasyTier 找到系统的 `Packet.dll`。[Npcap 安装指南](https://npcap.com/guide/npcap-users-guide.html)
2. 在第一台设备的「配对入网」页创建网络。跨公网时填写你的中继地址。在第二台设备粘贴配对码，或通过二维码传递。通过私密渠道共享配对码。
3. 在接收端启动所需服务并在「本机服务」中勾选。主控端在「在线设备」选择服务。撤销暴露只拒绝新连接，需立即终止本机现有隧道会话时使用「强制断开现有会话」。
4. 「网络诊断」执行第一跳、代理、中继、隧道四层检查。「导出脱敏报告」将当前结果保存到系统下载文件夹，可选 JSON 或 Markdown。

1. Select a native installer in GitHub Releases and verify it against the accompanying SHA-256 manifest. On Windows, install Npcap in WinPcap API-compatible mode so the pinned EasyTier executable can load the system's `Packet.dll`.
2. Create a network in **配对入网** (Pairing). Enter your relay address for remote access. Share the invitation privately with your second device and join there.
3. Start the target service and enable it in **本机服务** (Local services). Select the client on **在线设备** (Devices). Revocation rejects new connections. Restarting the receiving tunnel also closes existing sessions.
4. Open **网络诊断** (Diagnostics) for gateway/Wi-Fi quality, proxy routing, relay latency and peer metrics. Export the displayed snapshot to the Downloads folder as JSON or Markdown.

默认传输模式为 EasyTier Zero-TUN / smoltcp。Linux 支持可选的内核 TUN 和 systemd 服务。部署中继、传输决策和权限说明见项目文档。 / The default transport uses EasyTier Zero-TUN and smoltcp. Linux also supports an optional kernel TUN and systemd service. [Transport ADR](docs/ADR-001-transport-mode.md) · [Relay deployment](docs/SELF_HOST_RELAY.md) · [Linux and acceleration](docs/M3-NETWORK.md)

Windows 默认由系统路由选择中继出口，可使用 Tailscale 和副网卡上的种子。需要显式绑定时，在「设置 → 代理协同与直连」启用「绑定出站网卡」。代理协同会为已配置的中继维护 Mihomo TUN 排除项。

Windows follows the system route to each relay by default, including seeds reached through Tailscale or another adapter. Use **绑定出站网卡** in acceleration settings to enable interface binding. Proxy coordination maintains Mihomo TUN exclusions for configured relays.

## 无头使用 / Headless CLI

将发布的 `directlinkd` 与对应操作系统和架构的 EasyTier 2.6.4 `easytier-core`、`easytier-cli` 放在同一目录，或用全局参数 `--sidecar-dir` 指定组件目录。Windows 可执行文件带 `.exe` 后缀。Unix 下载的守护程序需要执行权限。源码构建时可运行 `node scripts/fetch-easytier.mjs` 准备并校验组件。

Place the native daemon next to the pinned EasyTier 2.6.4 core and CLI, or pass their directory with `--sidecar-dir`. Use the `.exe` files on Windows. On Unix, give the downloaded daemon executable permission. With a source checkout, the fetch script verifies both the upstream archive and its extracted executables.

```sh
directlinkd init --name workstation --relay ws://relay.example.com:8443/easytier
directlinkd up
```

在另一个终端运行以下命令。将邀请保存在仓库外的私有目录。 / Run the following in a second terminal. Use a private invitation directory outside the checkout.

```sh
directlinkd pair create --output /path/to/private/invite
# On the second device
directlinkd pair join --file /path/to/private/invite
directlinkd up
```

```sh
directlinkd diagnose
directlinkd diagnose --export report.json
directlinkd diagnose --export report.md
```

导出使用新文件名。报告中的中继和节点编号只在本次体检内有效。抖动为相邻成功样本 RTT 差值绝对值的平均值。2.4 GHz、第一跳抖动超过 50 ms 或协商 Tx 低于 12 Mbps 时界面会标记。TCP、WS、WSS 采样三次 TCP 握手，UDP 采样三次主机 ICMP 回显。Wi-Fi 数据取自默认网关接口，macOS 的 CoreWLAN 提供 Tx。控制器不可用、工具或权限不足时，对应指标显示为空。

Use a new filename for each export. Relay and node numbers are local to one report. Jitter is the mean absolute difference between consecutive successful RTT samples. The UI flags 2.4 GHz, gateway jitter above 50 ms and negotiated Tx below 12 Mbps. TCP-based relays use three TCP handshakes. UDP relays use three host ICMP echoes. Wi-Fi metrics describe the default gateway interface. CoreWLAN provides Tx on macOS. Missing tools, permissions or controller access appear as unavailable measurements. [Security and export fields](docs/SECURITY.md)

## 构建与发布 / Build and release

需要稳定版 Rust、Node.js 22.12+ 和 pnpm 10。Linux 需要 WebKitGTK 4.1、GTK 3、AppIndicator、librsvg、OpenSSL 和 libxdo 开发包。Windows 使用 MSVC 和 WebView2，macOS 使用 Xcode 命令行工具。 / Install stable Rust, Node.js 22.12+ and pnpm 10. Linux build dependencies are listed in the shared CI setup. Windows uses MSVC and WebView2. macOS uses Xcode Command Line Tools. [Native prerequisites](.github/actions/setup/action.yml)

```sh
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop typecheck
pnpm --dir apps/desktop build
cargo test --workspace
cargo clippy --workspace -- -D warnings
pnpm --dir apps/desktop tauri build
cargo build --release -p directlinkd
```

推送 `vX.Y.Z` 标签后，构建版本取自标签。发布工作流会在三端原生构建，按哈希锁定 EasyTier 并生成安装包、各平台守护程序与校验清单。 / Push a semantic version tag to version the native installers and daemon binaries, fetch hash-locked Sidecars and publish a checksum manifest. [CI](.github/workflows/ci.yml) · [Release](.github/workflows/release.yml) · [Archived project plan](docs/directlink_project_plan.md)

DirectLink 源码采用 Apache-2.0。随包的 EasyTier 采用 LGPL-3.0。 / DirectLink is licensed under Apache-2.0. The bundled EasyTier processes are licensed under LGPL-3.0. [License](LICENSE) · [Third-party notices and source](THIRD_PARTY_NOTICES.md)

嵌入 RustDesk 或其他 Rust 桌面端时，使用 `directlink-bridge` 的异步 API 和 `core-v0.2.0` 核心库标签。 / Embed the async Rust facade and pin the core tag. [Embedding DirectLink](crates/directlink-bridge/README.md)
