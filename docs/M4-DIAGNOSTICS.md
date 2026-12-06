# M4 交付与验收记录

2026-12-06，Ubuntu 22.04 x86_64。桌面「网络诊断」和 `directlinkd diagnose` 共用 Rust 探针与导出模型。桌面按钮导出屏幕上的快照。CLI 根据文件扩展名写出 JSON 或 Markdown。字段与使用示例见项目说明。[README](../README.md) · [安全边界](SECURITY.md)

## 实测结果

| 检查 | 结果 |
| --- | --- |
| Clash Verge 服务模式 | 临时配置及模拟管道枚举覆盖显式名称和服务名称不同、同 bearer 来自多个文件、同地址配置多个 bearer。动态管道尝试空凭据和 Verge 目录内各项唯一凭据。回归测试通过 |
| 前端 | `pnpm typecheck && pnpm build` 通过 |
| Rust | `cargo test --workspace` 通过 42 项，0 失败。其中核心库 22、平台库 17、中继复用器 3。另 1 项私有显示器剪贴板测试通过独立 Xvfb 运行 |
| 编译与静态检查 | `cargo clippy --workspace -- -D warnings`、`cargo fmt --all -- --check` 和整个工作区的三个 x86_64 目标检查均通过。目标为 `x86_64-unknown-linux-gnu`、`x86_64-pc-windows-gnu`、`x86_64-apple-darwin` |
| CLI 端到端 | 在独立网络、挂载和 PID 命名空间内，两台 EasyTier 2.6.4 实例报告 P2P。第一跳 ICMP 收到 10/10 个回包，配置的 TCP 中继端口完成 3/3 次握手。模拟 Mihomo 只收到 GET，读数命中 1 条目标连接，路由检测识别配置的 TUN 名 |
| 导出脱敏 | 夹具包含 IPv4、IPv6、主机名、网络名、生成的密钥、配对 URI、用户名和双平台私有路径。JSON 和 Markdown 均零命中。真实 CLI 双格式导出也过滤了测试配置、配对码和无关连接。重复导出到同一路径会保护已有文件 |
| Linux GUI | 在独立显示器和会话总线中，WebKitWebDriver 打开 DEB 内桌面程序，点击体检，确认四张卡片并点击导出两种格式。切换页面再返回可读取上次结果 |
| 打包与发布预演 | Linux Tauri 生成 DEB、AppImage，release 模式编译了 `directlinkd`。比对各平台 x86_64 的公开打包 Sidecar 与锁定 SHA-256。临时工作区应用测试版本标签后，桌面及守护程序版本一致，第三方依赖的锁定版本一致 |
| 工作流与仓库 | `actionlint` 通过两份工作流，`gitleaks` 对仓库发布文件扫描为 0 项命中。Linux 安装/卸载回滚测试在隔离环境通过 |

Linux 端到端用例可在取得锁定组件并编译守护程序后运行。脚本自行进入临时命名空间。

```sh
node scripts/fetch-easytier.mjs
cargo build --release -p directlinkd
python3 scripts/verify-diagnostics-linux.py
```

## 本轮变更文件清单

目录以仓库根为起点。原始计划书移入 `docs/`，根目录 `PLAN.md` 提供入口。

| 目录 | 文件 |
| --- | --- |
| 根目录 | `Cargo.lock`、`README.md`、`LICENSE`、`THIRD_PARTY_NOTICES.md`、`PLAN.md` |
| `docs/` | `directlink_project_plan.md`（从根目录移入）、`SECURITY.md`、`M4-DIAGNOSTICS.md` |
| `crates/directlink-core/src/` | `lib.rs`、`daemon.rs`、`diagnostics.rs` |
| `crates/directlink-platform/` | `Cargo.toml`、`src/lib.rs`、`src/network.rs` |
| `crates/directlink-platform/src/proxy_guard/` | `mod.rs`、`transport.rs`、`connections.rs` |
| `crates/directlink-platform/src/wifi/` | `mod.rs`、`linux.rs`、`macos.rs`、`windows.rs` |
| `crates/directlinkd/src/` | `main.rs` |
| `apps/desktop/src/` | `main.tsx`、`diagnostics.ts`、`pages/Diagnostics.tsx`、`style.css` |
| `apps/desktop/src-tauri/` | `src/commands.rs`、`src/desktop.rs`、`src/main.rs`、`tauri.conf.json`、`resources/THIRD_PARTY_NOTICES.md` |
| `apps/desktop/scripts/` | `stage-sidecars.mjs` |
| `.github/` | `actions/setup/action.yml`、`workflows/ci.yml`、`workflows/release.yml` |
| `scripts/` | `verify-diagnostics-linux.py`、`release-assets.py` |

## 遗留验证与测量边界

- 本地仓库尚无 Git remote。GitHub 托管矩阵、实际 Tag 发布、Windows MSI/NSIS 与 macOS DMG 的原生安装验收待首次远端运行。当前工作流生成常规安装包，Windows 代码签名与 macOS 签名、公证需要发布者身份。
- Wi-Fi 硬件指标受驱动和权限影响。Windows 使用 Native Wi-Fi，macOS 使用 CoreWLAN，Linux 使用 `iw` 并可从 NetworkManager 缓存补取频段和信号。CoreWLAN 提供发送速率，接收速率显示未知。三频 AP 漫游及 Windows 服务模式管道仍需对应硬件实测。
- TCP、WS 和 WSS 的连通指标采用 TCP 握手，UDP 中继采用主机 ICMP 回显。防火墙可能单独丢弃 ICMP。Mihomo 连接计数反映采样时刻的捕获情况，实际出口和匹配数分别展示。
- Windows 公开包依赖系统中以 WinPcap API 兼容模式安装的 Npcap。官方 EasyTier 可执行文件按锁定摘要分发，随上游归档提供的 Npcap DLL 仅在本地开发模式暂存。[第三方声明](../THIRD_PARTY_NOTICES.md)
