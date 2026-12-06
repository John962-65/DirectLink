# DirectLink 项目开发计划书（Codex 执行规范版）

> **工作代号**：`DirectLink`（可按需重命名）
> **目标形态**：跨平台轻量化 P2P 隧道管理客户端 + 无头守护进程 + 一键自建中继（**路线 A：隧道伴侣 + 外部远控/终端一键唤起**）
> **目标平台**：**macOS / Linux / Windows 三端全对等互控**（任意一台设备既可做主控端，也可做被控端）
> **发布定位**：初期个人/小团队自用，架构与合规按**开源发布**标准设计（主仓 MIT 或 Apache-2.0）

---

## 1. 产品定位与边界

### 1.1 核心痛点与价值
现有远程桌面与异地组网工具在真实环境中常同时撞上四个痛点：
1. **代理/TUN 冲突**：主控端或被控端开启 Clash Verge / Mihomo / Surge / Sing-box 的 TUN 模式后，P2P 组网虚拟网卡、DNS 解析或打洞流量被劫持，导致退回高延迟中转或直接失联；
2. **校园网/运营商 CGNAT 严格 NAT**：端口块分配（PBA）导致节点被识别为 `Symmetric`，无法 P2P 直连；
3. **同网段/校内绕路**：两台设备在同一局域网或校园网内，却仍绕公网中转；
4. **排障黑盒**：延迟从几十 ms 飙到上千 ms 时，用户分不清是本机 Wi-Fi 第一跳抖动、代理泄漏、还是对端隧道丢包。

**DirectLink 的核心定位**：将 **EasyTier 内核（Sidecar）** 与上述四类工程化能力封装成一个开箱即用的跨平台软件，用户通过**配对码**入网，在图形界面点击设备即可一键拉起 **RustDesk / SSH / RDP / macOS 屏幕共享（VNC）/ Input Leap（键鼠共享）**，彻底消除手写命令、记端口号与排障门槛。

### 1.2 明确的非目标（Non-Goals）
* **不重写远程桌面音视频编解码与桌面捕获层**：直接复用系统及生态成熟工具（RustDesk、OpenSSH、RDP、VNC、Input Leap）。
* **不关闭、破坏或接管用户的系统代理/TUN**：所有代理协同仅以最小白名单（`route-exclude-address` / 独立策略路由）共存。
* **不在代码仓库中包含任何真实个人 IP、密钥、口令或第三方大型二进制文件**。

### 1.3 开源协议与合规边界
* **本项目源码**：建议采用 `Apache-2.0` 或 `MIT`。
* **EasyTier（`easytier-core` / `easytier-cli`，LGPL-3.0）**：以**独立 Sidecar 可执行文件进程调用**（不静态链接），并在发布包中附带 `THIRD_PARTY_NOTICES.md` 与对应版本源码获取链接。
* **RustDesk（AGPL-3.0）等外部客户端**：采用**检测本机安装路径 + 命令行唤起 + 未安装时跳转官方下载页**的模式，不捆绑修改版二进制，无传染风险。

---

## 2. 系统总体架构

```mermaid
flowchart LR
    subgraph PeerA["设备 A (Win / macOS / Linux)"]
        UI_A["DirectLink GUI / 托盘"]
        Core_A["directlink-core (Rust)"]
        ET_A["easytier-core Sidecar"]
        App_A["外部客户端 (RustDesk / SSH / RDP / VNC)"]
        UI_A --> Core_A
        Core_A --> ET_A
        Core_A --> App_A
        App_A -. "127.0.0.1:动态端口" .-> ET_A
    end

    subgraph Relay["自建中继节点 (Docker Compose)"]
        Mux["单端口复用器 (TCP 8443/443)"]
        ET_R["easytier-relay (private-mode)"]
        HB["可选 RustDesk hbbs/hbbr"]
        Mux --> ET_R
        Mux --> HB
    end

    subgraph PeerB["设备 B (Win / macOS / Linux)"]
        ET_B["easytier-core Sidecar"]
        Core_B["directlink-core / directlinkd"]
        Svc_B["本机暴露服务 (RustDesk / SSH / RDP / VNC)"]
        Core_B --> ET_B
        ET_B -. "白名单受控转发" .-> Svc_B
    end

    ET_A <== "首选 UDP P2P / 局域网直连" ==> ET_B
    ET_A -. "信令与弱网兜底中转 (WS/TLS)" .-> Mux
    ET_B -. "信令与弱网兜底中转 (WS/TLS)" .-> Mux
```

### 2.1 三端互控的核心传输机制（关键架构决策）

为了同时满足「**macOS / Linux / Windows 三端互控**」与「**默认零虚拟网卡冲突、免管理员权限可运行**」，采用 **双模式传输架构**：

#### 模式一：默认 Zero-TUN 用户态互控模式（全平台首选）
* 每个节点启动 `easytier-core`（2.6.x+）时采用统一零驱动参数：
  * `--no-tun true --use-smoltcp true --bind-device true`
  * `--disable-tcp-hole-punching true`（防止本机代理 TUN 伪造 1ms TCP SYN-ACK 干扰打洞）
  * `--need-p2p true --latency-first true --enable-kcp-proxy true`
  * `-r 127.0.0.1:<rpc_port>`（仅本机监听的 RPC 端口）
* **双向暴露策略（须在 M0 实测验证）**：
  * 每个节点持有独立节点虚拟 IP（如 `10.144.<h>.<l>/16`）与唯一映射服务 IP（如通过 `-n 127.0.0.1/32->10.145.<h>.<l>/32` 借助 `smoltcp` 子网映射将本机服务映射到虚拟网段）；
  * **安全白名单（默认零暴露）**：强制配置 `easytier-core` 的 `tcp_whitelist` / `udp_whitelist`（运行时可通过 `easytier-cli whitelist set-tcp/set-udp` 热更新），**只允许用户显式勾选开启的服务端口**（如 `21118`, `22`, `3389`, `5900`, `24800`）进入，阻止任意本机端口暴露；
  * **若 M0 验证发现某平台 `smoltcp` 访问 `127.0.0.1` 受限**：启用备选方案——在 `directlink-core` 内置轻量本地端口桥接（绑定非回环私有接口或采用 EasyTier 允许的本机地址映射），并把结论沉淀为 `docs/ADR-001-transport-mode.md`。
* **主控侧动态连接**：
  * 点击某台设备的某项服务时，`directlink-core` 自动分配本机空闲端口 `127.0.0.1:<local_port>`，调用 `easytier-cli -p <rpc> port-forward add tcp/udp 127.0.0.1:<local_port> <peer_service_ip>:<service_port>`，无需重启 `easytier-core`；
  * 随即拉起对应的本机客户端指向 `127.0.0.1:<local_port>`。

#### 模式二：可选 Kernel TUN 模式（高级/Linux 无头服务器增强）
* 面向需要直接 `ping` 虚拟 IP、跨设备直接用真实 IP 访问任意端口、或运行在无桌面 Linux 服务器上的场景；
* Linux 下由安装器自动创建低权限系统用户、配置 `systemd` 独立挂载 `/etc/resolv.conf`（`PrivateMounts=yes` + `BindReadOnlyPaths`）以及内核策略路由（`ip rule` uidrange + 中继 IP + 虚拟网段直通主路由表），与 Clash/Mihomo TUN 完全隔离共存。

---

## 3. 核心功能模块规格

### 模块 A：Sidecar 进程管理与 EasyTier JSON 控制层
* 统一通过生成临时受限权限的 `easytier.toml`（`-c <path>`）启动 `easytier-core`，避免密钥出现在进程命令行参数（`ps` / Task Manager 可见）。
* 状态与控制全部基于已验证的 EasyTier 2.6.x 结构化接口：
  * `easytier-cli -p <rpc> -o json peer`：获取所有节点在线状态、`cost`（`Local`/`p2p`/中转跳数）、`lat_ms`、`loss_rate`、`tunnel_proto`、`nat_type`、`rx_bytes`/`tx_bytes`；
  * `easytier-cli -p <rpc> -o json node`：获取本机 `peer_id`、`stun_info`（NAT 类型、公网 IPv4/IPv6、映射端口范围）、监听地址；
  * `easytier-cli -p <rpc> port-forward add|remove|list`：动态增删本地转发；
  * `easytier-cli -p <rpc> whitelist set-tcp|set-udp|show`：动态增删本机暴露端口白名单；
  * `easytier-cli -p <rpc> connector add|remove|list`：动态注入/移除局域网或校内直连节点。
* 崩溃自动拉起（指数退避）、应用退出时确保子进程被干净清理（Windows Job Object / Unix 进程组）。

### 模块 B：安全配置与配对入网（替代手写密钥与端口）
* **配置存储**：
  * 非敏感配置存放在标准应用目录（`config.toml`）；
  * `network_secret`、中继鉴权凭据存入系统钥匙串（`keyring` crate：Windows Credential Manager / macOS Keychain / Linux Secret Service，无头 Linux 降级为 `0600` 权限独立文件）。
* **一键配对码（Invite URI / QR Code）**：
  * 格式：`directlink://join?v=1&d=<base64url-json>`，内置 `network_name`、`network_secret`、`relay_urls`、可选 `subnet_cidr`；
  * 新设备粘贴配对码或扫码后自动分配不冲突的 `node_id`（基于机器指纹哈希 + 冲突检测）与虚拟 IP，10 秒内入网。

### 模块 C：代理/TUN 共存守护引擎（Proxy Coexistence Guard）
* **自动检测并适配 Clash Verge Rev / Mihomo（Win / macOS / Linux 桌面）**：
  * Windows：自动探测 `\\.\pipe\verge-mihomo-*`（Named Pipe）及本地 `config.yaml` 中配置的 External Controller；
  * macOS / Linux：自动探测常见 Mihomo / Clash Verge Unix Domain Socket 或 `127.0.0.1:9090/9097` HTTP Controller；
  * 读取当前 `tun.route-exclude-address`，以**增量合并**方式调用 `PATCH /configs` 注入：
    1. 中转服务器公网 IP `/32`；
    2. 虚拟网段（如 `10.144.0.0/15`）；
    3. 动态发现的对端公网 IP `/32`（或用户配置的直连网段，如校园出口段）；
  * 后台每 30 秒及网络切换事件发生时静默复核，防止代理软件重载配置后冲掉排除列表。
* **Linux 无头模式**：提供可选的特权安装脚本/子命令，配置 `ip rule` 旁路与独立 DNS，卸载时可完整清理还原。

### 模块 D：NAT 穿透增强与局域网/校内直连加速
* **CGNAT PBA 端口块优化器（可选开启，Linux 优先支持系统级调优）**：
  * 周期读取 `node.stun_info`；若检测为 `Symmetric`，自动探测当前公网出口在 4 个常见 16K 端口块（含 Block 0 `2048..15872`、Block 1 `16896..32256`、Block 2 `33280..48640`、Block 3 `49664..65024`）上的映射行为；
  * 定位到 Cone 端口块后，在 Linux 拥有权限时自动锁定 `net.ipv4.ip_local_port_range` 并平滑重载；无权限时给出明确提示与一键命令。
* **局域网与同校直连加速**：
  * 通过 mDNS/局域网 UDP 广播发现同二层网络中的同网节点，直接调用 `connector add` 建立 `< 2 ms` 直连；
  * 可选开启路由器 UPnP IGD 端口映射（TCP/UDP `11010`），通过 EasyTier 虚拟网内部轻量信标端点同步路由 WAN 侧地址（如校园内网 `10.x.x.x:11010`），实现跨路由器同校内网 `1~2 ms` 互连；
  * 检测到网络变更或探测超时后自动清理失效 connector。

### 模块 E：跨平台外部客户端一键唤起器

| 服务类型 | 默认端口（TCP/UDP） | Windows 唤起方式 | macOS 唤起方式 | Linux 唤起方式 |
| :--- | :--- | :--- | :--- | :--- |
| **RustDesk** | `21118` (TCP+UDP) | `rustdesk.exe --connect 127.0.0.1:<p>` | `open -a RustDesk --args --connect 127.0.0.1:<p>` | `rustdesk --connect 127.0.0.1:<p>` |
| **SSH** | `22` (TCP) | `wt ssh` / `powershell ssh` | `osascript` 拉起 Terminal / iTerm2 | 检测 `x-terminal-emulator` / `gnome-terminal` / `konsole` |
| **RDP** | `3389` (TCP) | `mstsc /v:127.0.0.1:<p>` | 生成临时 `.rdp` 用 `open` 拉起 Windows App | `xfreerdp3` / `xfreerdp` / `remmina` |
| **VNC / 屏幕共享** | `5900` (TCP) | 可配置本机 VNC 客户端路径 | `open vnc://127.0.0.1:<p>`（系统原生屏幕共享） | `vncviewer` / `remmina` |
| **Input Leap（键鼠）** | `24800` (TCP) | 按配置拉起 `input-leapc` / `input-leaps` | 拉起 `InputLeap` CLI | 拉起 `input-leapc` / `input-leaps` |

* 支持用户自定义任意其他 TCP/UDP 端口转发服务（如 Web UI、Jupyter、VS Code Remote-SSH 快捷配置同步）。

### 模块 F：一键分层网络体检面板（Diagnostics）
用户遇到延迟飙升时点击「一键体检」，并行执行 4 层探针并输出清晰中文/英文诊断结论：
1. **本机链路层**：获取默认网关 IP、连续 10 次 Ping 网关计算 `min/avg/max/jitter`；Wi-Fi 环境下读取频段（2.4 GHz / 5 GHz / 6 GHz）、信号强度与协商 Tx/Rx 速率（Windows: `netsh wlan` / Native WiFi API；macOS: CoreWLAN；Linux: `iw` / `nmcli`）。发现 **2.4 GHz + 网关抖动 > 50 ms 或 Tx 速率异常偏低** 时直接标红提示根因在本地 Wi-Fi。
2. **代理共存层**：检查本机路由出口与 Mihomo `/connections` 中是否存在 EasyTier / 中继 IP 泄漏。
3. **中继连通层**：测本机到中继服务器的延迟与抖动。
4. **隧道质量层**：读取 EasyTier 各节点 `cost`、`nat_type`、`lat_ms`、`loss_rate`。
5. **一键导出脱敏诊断包**：自动替换所有公网 IP、网络名、密钥与用户名后导出 JSON/Markdown 报告。

---

## 4. 技术栈与仓库结构

### 4.1 选型理由
* **后端与守护进程**：**Rust（Cargo Workspace）**
  * 桌面端（Tauri v2）与无头服务器守护进程（`directlinkd`）**100% 共享核心逻辑 crate**；
  * 内存占用极低（常驻 < 30 MB）、零运行时依赖、单二进制交付。
* **桌面 GUI**：**Tauri v2 + React 19 + TypeScript + Tailwind CSS v4**
  * 安装包体积小（约 15~25 MB，含 Sidecar），原生托盘、自启、多平台打包开箱即用。
* **自建中继部署**：**Docker Compose**（`easytier-core` relay 模式 + 轻量单端口 TCP 复用器 + 可选 RustDesk `hbbs`/`hbbr`）。

### 4.2 Monorepo 目录结构

```text
directlink/
├── Cargo.toml                        # Rust Workspace 根配置
├── package.json                      # pnpm workspace (前端/Tauri)
├── crates/
│   ├── directlink-core/              # 跨平台核心库（无 GUI 依赖）
│   │   └── src/
│   │       ├── config.rs             # Profile/Service/PairCode 模型与校验
│   │       ├── secret.rs             # Keyring + 文件降级密钥管理
│   │       ├── sidecar.rs            # easytier-core 进程管理 & toml 生成
│   │       ├── easytier_cli.rs       # easytier-cli -o json 强类型封装
│   │       ├── forwarder.rs          # 动态本地端口分配与转发池
│   │       ├── diagnostics.rs        # 分层诊断编排与脱敏报告导出
│   │       └── discovery.rs          # LAN/UPnP/信标发现状态机
│   ├── directlink-platform/          # OS 适配层（条件编译）
│   │   └── src/
│   │       ├── proxy_guard/          # Mihomo Pipe / UDS / HTTP API 守护
│   │       ├── wifi/                 # Win / macOS / Linux Wi-Fi 与网关探测
│   │       ├── launcher/             # RustDesk / SSH / RDP / VNC / InputLeap 唤起
│   │       ├── pba_tuner.rs          # CGNAT PBA 端口块探测与 Linux 调优
│   │       └── linux_tun.rs          # Linux systemd + ip rule 旁路生成/清理
│   └── directlinkd/                  # 无头 CLI & 后台服务（Linux/macOS/Win）
│       └── src/main.rs               # join / up / status / expose / diagnose / install-service
├── apps/
│   └── desktop/                      # Tauri v2 桌面端
│       ├── src-tauri/                # Tauri 命令桥接、托盘、自启、Sidecar 打包
│       └── src/                      # React + TS 前端页面
│           ├── pages/Devices.tsx     # 设备卡片、延迟/丢包、一键连接
│           ├── pages/Services.tsx    # 本机暴露服务与端口白名单开关
│           ├── pages/Diagnostics.tsx # 一键分层体检与脱敏导出
│           ├── pages/Pairing.tsx     # 生成/扫码/粘贴配对码
│           └── pages/Settings.tsx    # 中继、代理共存、开机自启、高级模式
├── deploy/
│   └── relay/
│       ├── docker-compose.yml        # 一键拉起私有中继 + 单端口复用
│       ├── mux/                      # 轻量单端口复用服务（Rust 实现，零依赖）
│       └── .env.example              # 中继环境变量模板
├── scripts/
│   ├── fetch-easytier.mjs            # 按平台+版本+SHA256 拉取 Sidecar 二进制
│   └── install-linux.sh              # Linux 无头节点一键安装/卸载脚本
├── docs/
│   ├── ADR-001-transport-mode.md     # M0 传输验证决策记录
│   ├── SELF_HOST_RELAY.md            # 自建中继指南
│   └── SECURITY.md                   # 安全模型与密钥管理说明
├── .github/workflows/
│   ├── ci.yml                        # cargo test/clippy + frontend check
│   └── release.yml                   # Win/macOS/Linux 自动构建与发布
├── LICENSE
└── THIRD_PARTY_NOTICES.md
```

---

## 5. 分阶段执行计划（Milestones for Codex）

> **给 Codex 的执行策略**：严格按 **M0 → M1 → M2 → M3 → M4** 顺序推进；每个阶段必须全部通过验收标准与自动化测试后，再进入下一阶段。

### M0：传输与安全边界技术验证（Spike）
* **目标**：在正式写业务代码前，用最小验证脚本确认三端 Zero-TUN 双向互控的可行性与边界条件。
* **核心任务**：
  1. 初始化 Monorepo 骨架（Cargo Workspace + `scripts/fetch-easytier.mjs`，支持校验 SHA256 下载 EasyTier 2.6.x 对应平台二进制）；
  2. 验证 EasyTier `--no-tun true --use-smoltcp true -n 127.0.0.1/32->10.145.x.y/32` 搭配 `tcp_whitelist` / `udp_whitelist`：
     * TCP 服务（如本地 echo/SSH）是否能从对端通过 `port-forward` 互通；
     * UDP 服务（如 RustDesk `21118`）是否能通过 `port-forward` 互通；
     * 未加入白名单的本机其他端口是否被可靠拦截；
  3. 若回环地址 `127.0.0.1` 在 `smoltcp` 下存在平台限制，实测备选方案（轻量反向本地桥接或双模式切换），将最终结论与测试数据写入 `docs/ADR-001-transport-mode.md`。
* **验收标准（DoD）**：
  * `docs/ADR-001-transport-mode.md` 结论明确、无未决假设；
  * `scripts/fetch-easytier.mjs` 在当前平台可一键下载并校验 `easytier-core` 与 `easytier-cli`。

### M1：核心引擎 + 无头守护进程 + 自建中继（Core MVP）
* **目标**：完成不依赖 GUI 的端到端 CLI/Daemon 闭环，支持任意两台设备配对入网、安全暴露服务并建立低延迟直连。
* **核心任务**：
  1. 实现 `directlink-core`：
     * `config.rs` / `secret.rs`：配置文件读写、系统钥匙串存储、配对码（`directlink://join?...`）生成与解析；
     * `sidecar.rs`：根据配置生成 `0600` 权限 `easytier.toml`、拉起并看护 `easytier-core`、退出时清理子进程；
     * `easytier_cli.rs`：封装 `-o json peer`、`-o json node`、`port-forward`、`whitelist`、`connector` 的强类型 Rust 接口；
     * `forwarder.rs`：动态分配本机空闲端口并管理 `peer + service -> local_port` 生命周期；
  2. 实现 `directlinkd` CLI 子命令：
     * `directlinkd init` / `pair create` / `pair join <uri>`
     * `directlinkd up` / `status --json`
     * `directlinkd expose enable|disable <service>`
     * `directlinkd connect <peer> <service>`
  3. 实现 `deploy/relay/`：
     * Rust 编写轻量单端口协议复用器 `mux`（按首包特征分流 WebSocket/EasyTier 与可选 RustDesk 流量，带连接超时和内存上限）；
     * `docker-compose.yml` + `.env.example` + `docs/SELF_HOST_RELAY.md`。
* **验收标准（DoD）**：
  * `cargo test --workspace` 与 `cargo clippy --workspace -- -D warnings` 全绿（含 `easytier-cli` JSON 解析、配对码编解码、白名单生成、端口池单元测试）；
  * 至少两台机器使用配对码入网，`directlinkd status` 正确显示 P2P 状态与延迟，且能通过动态本地转发连通 SSH 或 RustDesk。

### M2：Tauri v2 跨平台桌面客户端（Win / macOS / Linux GUI）
* **目标**：提供零命令行门槛的图形化托盘应用，实现三端可视化互控。
* **核心任务**：
  1. 搭建 `apps/desktop`（Tauri v2 + React + TS + Tailwind），复用 `directlink-core` 与 `directlink-platform`；
  2. 实现 5 个核心界面与系统集成：
     * **设备列表页**：实时展示在线设备、OS 标识、连接徽章（`局域网直连` / `P2P 直连` / `中转`）、实时延迟与丢包率、一键连接按钮（RustDesk / SSH / RDP / VNC / 自定义端口）；
     * **本机服务暴露页**：开关控制是否允许他人连接本机 RustDesk / SSH / RDP / VNC / Input Leap，默认全部关闭，变更实时同步到 EasyTier 白名单；
     * **配对入网向导**：创建新私有网络、展示二维码与配对链接、粘贴配对码加入；
     * **设置页**：中继地址、开机自启、系统托盘最小化、外部客户端自定义路径、高级模式（KCP/QUIC 开关、可选 TUN 模式）；
     * **系统托盘**：右键快速查看在线节点、一键连接常用设备、重启隧道、退出并清理子进程；
  3. 实现 `directlink-platform/src/launcher/` 三端外部客户端检测与唤起逻辑（未安装时友好提示并提供下载链接）。
* **验收标准（DoD）**：
  * 前端 `pnpm typecheck && pnpm build` 与 `cargo tauri build`（当前平台）构建通过；
  * GUI 点击任意在线设备的 RustDesk / SSH 按钮，自动分配本地转发并成功拉起客户端，关闭软件后无残留 `easytier-core` 僵尸进程。

### M3：代理/TUN 共存守护 + CGNAT 穿透增强 + 校内/局域网加速
* **目标**：将实战中攻克的三大网络疑难彻底产品化、自动化。
* **核心任务**：
  1. 实现 `proxy_guard`：
     * Windows Named Pipe（`\\.\pipe\verge-mihomo-*`）与跨平台 HTTP/Unix Socket Controller 客户端；
     * 自动读取并增量 `PATCH /configs` 更新 `tun.route-exclude-address`，定时守护且可一键查看当前生效的排除列表；
  2. 实现 `pba_tuner.rs`：
     * 检测 `Symmetric` NAT 时自动执行 4 区块（含 Block 0 `2048..15872`）STUN 探测；
     * Linux 具备权限时自动调优 `ip_local_port_range`；其他环境展示探测结论与建议；
  3. 实现 `discovery.rs`：
     * 局域网 mDNS/广播发现同网节点并自动 `connector add`；
     * 可选 UPnP IGD 映射 + 同网信标同步（跨路由器校园内网加速），切网自动回收失效连接；
  4. 实现 `linux_tun.rs` 与 `scripts/install-linux.sh`：
     * 支持 Linux 服务器安装为 `systemd` 服务，一键启用/卸载独立用户 + `ip rule` + 独立 `resolv.conf` 旁路。
* **验收标准（DoD）**：
  * Mock 测试覆盖 Mihomo Pipe/HTTP 增量合并逻辑（确保不覆盖用户原有规则、不重复追加）；
  * 在开启 Clash Verge TUN 的真实设备上，EasyTier 流量不经过代理节点，P2P 正常建立。

### M4：一键分层网络体检 + CI/CD 多端发布 + 开源收尾
* **目标**：达到可公开开源发布的工程质量与可维护性。
* **核心任务**：
  1. 实现 `diagnostics.rs` 与 `wifi/` 三端适配（Windows / macOS / Linux 网关探测、连续 Ping 抖动统计、Wi-Fi 频段与 Tx/Rx 速率解析、代理泄漏检查、隧道质量汇总）；
  2. 在桌面端 `Diagnostics.tsx` 提供可视化分段体检卡片与「导出脱敏诊断报告」按钮；
  3. 编写 GitHub Actions：
     * `ci.yml`：Linux / macOS / Windows 三平台矩阵执行 `cargo test`、`clippy`、前端构建；
     * `release.yml`：打 Tag 时自动拉取各平台 EasyTier Sidecar、构建并发布 Windows（`.msi`/`.exe`）、macOS（`.dmg`）、Linux（`.AppImage`/`.deb` + `directlinkd`）及 `SHA256SUMS.txt`；
  4. 完善 `README.md`（中英双语）、`LICENSE`、`THIRD_PARTY_NOTICES.md`、`SECURITY.md`。
* **验收标准（DoD）**：
  * 脱敏报告单元测试验证公网 IP、密钥、主机敏感路径 100% 被打码；
  * CI 三端矩阵绿灯通过，仓库扫描无任何硬编码密钥或私人 IP。

---

## 6. 给 Codex 的执行红线与开发纪律

请 Codex 在执行过程中严格遵守以下约束：
1. **安全与隐私红线**：
   * 严禁在任何代码、测试样例、文档中写入真实公网 IP、私人域名、真实密钥；统一使用 `relay.example.com`、`198.51.100.10`（RFC 5737 示例地址）与占位密钥。
   * 严禁将 `network_secret` 拼入 `easytier-core` 命令行参数；必须写入权限受限的临时配置文件传给 `-c`。
   * 严禁修改、关闭用户的 Clash/Mihomo TUN 开关，也严禁在未获确认时重启用户网卡或断开 Wi-Fi。
2. **跨平台编译纪律**：
   * 所有 OS 专属 API（Win32 Named Pipe、`netsh`、macOS CoreWLAN/AppleScript、Linux `ip rule`/systemd）必须隔离在 `crates/directlink-platform` 内并通过 `#[cfg(target_os = "...")]` 条件编译，保证 `directlink-core` 在三大平台零平台分支干净编译。
3. **测试先行与小步验证**：
   * 外部命令与系统接口均需抽象 Trait（如 `EasyTierClient`、`MihomoController`、`WifiProbe`），保证核心状态机可在无真实网络和代理软件的 CI 环境中通过单元测试。
   * 每个里程碑结束时必须输出：**变更文件清单、已运行的验证命令与实测结果、遗留风险**。
4. **严禁提交大体积二进制**：
   * `easytier-core` / `easytier-cli` 必须列入 `.gitignore`，统一通过 `scripts/fetch-easytier.mjs` 在开发初始化或 CI 构建阶段按固定版本和 SHA256 校验拉取。

---

## 7. 给用户的 Codex 分步触发建议

建议**不要一次性把整份计划书丢给 Codex 要求全部写完**，按下面 5 轮分阶段投喂，成功率最高：

1. **第 1 轮（M0）**：`"阅读 directlink_project_plan.md，先只执行 M0：初始化仓库骨架、编写 fetch-easytier 脚本，并完成 Zero-TUN 双向互控与白名单验证，产出 docs/ADR-001-transport-mode.md。"`
2. **第 2 轮（M1）**：`"基于 ADR-001 结论执行 M1：实现 directlink-core、directlinkd 与 deploy/relay，确保 cargo test 和 clippy 全通过。"`
3. **第 3 轮（M2）**：`"执行 M2：基于 Tauri v2 构建 apps/desktop，接入 directlink-core，完成设备列表、服务暴露白名单、配对向导、托盘和三端客户端唤起。"`
4. **第 4 轮（M3）**：`"执行 M3：实现 proxy_guard（Clash/Mihomo 共存）、pba_tuner、LAN/UPnP 发现与 Linux systemd 安装脚本，并补齐 mock 单元测试。"`
5. **第 5 轮（M4）**：`"执行 M4：实现三端分层网络诊断与脱敏导出，配置 GitHub Actions 三端 CI/Release 流程与开源合规文档。"`
