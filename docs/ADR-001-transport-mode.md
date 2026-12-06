# ADR-001　Zero-TUN 服务寻址与端口白名单

记录日期为 2026-12-06（UTC+8）。项目负责人在 M1 启动时确认 M0 三平台原生复测和跨系统验证均已通过，ADR-001 已定案。下列探针计数来自初次 Linux 验证。

## 传输决策

DirectLink 的默认模式使用对端自身的虚拟 IPv4 地址。主控端将 `127.0.0.1:<动态端口>` 转发到 `<对端节点虚拟 IP>:<服务端口>`。对端 EasyTier 的 Zero-TUN 用户态代理连接自己的回环服务。每台设备只需要一个节点地址，服务配置由接收端控制。

任务书提出的单独服务地址使用回环子网映射。Linux 上的初次验证发现，这个方案在默认关闭阶段仍向测试 TCP 服务交付了流量，因此未通过端口隔离验收。后续 80 项探针使用节点自身地址，并省去子网通告。

TCP 与 UDP 分别维护白名单。EasyTier 2.6.4 对空列表会跳过对应协议的规则生成。对于某个协议的零个启用服务，配置写入 `["0"]`，让正常服务端口全部落入拒绝规则。开放时以实际选中的端口集合替换，撤销最后一项时恢复 `["0"]`。端口 0 仅作为内部配置值，用户可选服务端口范围为 1–65535。[上游白名单规则生成代码](https://github.com/EasyTier/EasyTier/blob/v2.6.4/easytier/src/common/acl_processor.rs)

两个节点均启用 `no_tun`、`use_smoltcp`、`need_p2p`、`latency_first` 和 `enable_kcp_proxy`。RPC 和主控侧转发端口仅监听 IPv4 回环。每次测试生成独立网络名、密钥和实例 ID，密钥写入私有临时目录，Sidecar 通过 `-c` 读取配置。Unix 核对配置文件模式为 `0600`。Windows 测试入口在写文件前为临时目录设置当前用户的访问权限。

## EasyTier 2.6.4 动态转发归零

客户端 Sidecar 启动时保留一条 TCP 规则，源和目标都写为 `127.0.0.1:0`。源端由操作系统分配空闲回环端口，目标端口 0 无可连接服务。守护在就绪时从 RPC 核对规则。用户、桌面会话和校内元信息转发均可独立释放，占位规则随 Sidecar 退出回收。CLI 和 GUI 的活动转发数只统计用户规则。

上游 2.6.4 在清空转发后释放 smoltcp 网络对象，随后只有虚拟地址变化才会重新创建。CI 使用两个真实 Sidecar、独立身份、仅回环的载体与回显服务，关闭 KCP，连续执行两轮分配、回显、清空和旧端口回收。第二轮使用新的本机端口，同一 Sidecar 持续运行。[上游转发实现](https://github.com/EasyTier/EasyTier/blob/v2.6.4/easytier/src/gateway/socks5.rs)

## 实测数据

使用官方发布包的 `easytier-core` 和 `easytier-cli`，两者报告的版本均为 `2.6.4-8428a89d`。一次测试启动两个独立实例，双方在 CLI 中都必须看到对方处于 `p2p`。每个方向都有四个真实的回环服务，涵盖 TCP 和 UDP 各自可开放的端口与始终关闭的对照端口。

| Linux x86_64 环境 | 节点间载体 | 检查数 | 结果 |
| --- | --- | ---: | --- |
| 普通用户，同机双进程 | 本机 TCP 回环，`bind_device=false` | 40 | 全部通过 |
| 两个容器，各有独立网卡、回环和网络命名空间 | Docker 内部网络，`bind_device=true` | 40 | 全部通过 |

容器使用普通用户，移除全部 Linux capabilities，根文件系统只读。测试使用显式节点地址，关闭外部 STUN、UPnP 和自动打洞。两个环境均在结束时清理本次实例及临时配置。

| 接收端 A 开放 | 接收端 B 开放 | 每种环境应回显 | 每种环境应拦截 |
| --- | --- | ---: | ---: |
| 全关 | 全关 | 0 | 8 |
| TCP | UDP | 2 | 6 |
| TCP 和 UDP | TCP 和 UDP | 4 | 4 |
| UDP | TCP | 2 | 6 |
| 全部撤销 | 全部撤销 | 0 | 8 |

两种环境合计 **16 次允许、64 次拦截**。允许探针必须返回目标服务的随机标识及完整请求数据。每个服务先做本地回显自检，每一轮再核对实际收到的 TCP 连接数或 UDP 数据报数，因此收发超时本身不足以判定拦截成功。脚本还逐项核对 RPC 中的源地址、目标地址、协议、端口以及热更新后的白名单。

## 复测

在项目根目录执行。下载脚本依赖 Node.js、curl，以及 Linux/macOS 的 unzip 或 Windows 自带的 tar.exe。传输测试使用 Python 3 标准库。Linux 本次运行使用 Node.js 24 和 Python 3.10。

```sh
node scripts/fetch-easytier.mjs
python3 scripts/verify-m0.py
python3 scripts/verify-m0.py --docker
```

Windows 使用 `python scripts/verify-m0.py`。最后一条命令用于装有 Docker 的 Linux 主机。成功时每种环境报告 `40 tunnel probes`。仓库的手动工作流 `M0 transport` 在 Linux、macOS、Windows 原生 runner 分别运行同一套双节点检查。[原生复测工作流](../.github/workflows/m0-transport.yml)

下载脚本锁定 Linux、macOS、Windows 各自的 x64 和 arm64 发布包。六个归档均与上游列出的 SHA-256 对照，并从已验证的归档派生文件级摘要。Windows 同时提取运行依赖 `Packet.dll`。本机冷启动下载与缓存复用均通过。在临时副本中另行核对了归档摘要错误、单文件摘要错误、三个并发初始化、缓存文件损坏后的修复以及离线缓存命中。前两项在安装文件前报错。[发布资产及摘要](https://github.com/EasyTier/EasyTier/releases/expanded_assets/v2.6.4) · [项目摘要清单](../scripts/easytier-lock.json)

Rust 骨架通过 `cargo fmt --all -- --check`、`cargo test --workspace --offline` 与 `cargo clippy --locked --workspace --offline -- -D warnings`。本次使用独立的 Rust 1.85.1 工具链。当前 crate 的 Rust 用例数为 0，以上收发和拦截数据来自实际 Sidecar 进程。

## 验收范围与下一步

版本清单覆盖六个构建目标。本页保存的原始运行数据来自 Linux x86_64，三平台与异构互通的后续验收结果由项目负责人确认。

白名单撤销覆盖此后新建的 TCP 连接与新发起的 UDP 流。既有长连接的主动断开语义尚待验证。SSH、RustDesk 的端到端接入属于 M1。这里的 `p2p` 数据来自受控直连环境，公网 NAT 穿透、代理共存和实际业务延迟各自需要后续里程碑的网络条件。

## 本轮文件

| 文件 | 用途 |
| --- | --- |
| `Cargo.toml`、`Cargo.lock`、`crates/directlink-core/{Cargo.toml,src/lib.rs}` | 可编译的 Cargo 工作区和共享库入口 |
| `.gitignore` | 排除 Sidecar、下载缓存、构建产物和 Python 缓存 |
| `scripts/fetch-easytier.mjs`、`scripts/easytier-lock.json` | 按主机平台获取并核对发布包及可执行文件 |
| `scripts/verify-m0.py`、`scripts/m0_peer.py` | 创建并清理测试环境，执行双向收发、白名单切换和服务端计数 |
| `.github/workflows/m0-transport.yml` | 手动触发三平台原生验证 |
| `docs/ADR-001-transport-mode.md` | M0 决策、证据与平台验收状态 |
