# M3 网络协同与 Linux 服务

桌面端在「设置 → 代理协同与直连」显示控制器、读回的完整排除列表、PBA 各区块观测结果和 IGD 状态。无头端通过 `directlinkd status --json` 的 `acceleration` 字段读取同一份状态。每台设备在自己的受限 `config.toml` 中保存开关，配对邀请只携带入网参数。

## 代理与端口块

默认开启代理协同与 LAN 广播。守护读取本地控制器配置，对已配置中继或种子的 IPv4 /32、IPv6 /128、节点虚拟网段、对端公网 IPv4 和自定义 CIDR 去重。PATCH 携带读回的原始 `enable` 与合并后的 `route-exclude-address`。Mihomo 的 `tunSchema.Enable` 是普通布尔值。提交一个省略此字段的 `tun` 对象会把运行中的开关置为假。守护在写入前复读，在写入后验证，每 30 秒及检测到网络变化时复核。控制器接受的排除项按增量保留。需要收窄旧排除范围时，可先停止相应守护，再从控制器删除对应项。[上游 PATCH 实现](https://github.com/MetaCubeX/mihomo/blob/Meta/hub/route/configs.go)

「绑定出站网卡」对应本机 `[acceleration].bind_device`。Windows 默认关闭，EasyTier 按系统路由表选择出口，兼容 Tailscale 的 `100.64.0.0/10` 和副网卡上的种子。Linux 和 macOS 默认开启。旧配置自动采用本机平台默认值，手动选择保存在本机。桌面端保存设置会重启本机隧道。

使用系统路由并开启代理协同时，守护在 Sidecar 首次拨号前尝试将已配置中继、种子和虚拟网段加入 Mihomo 排除列表。已连接的控制器写入后未确认排除项时，守护会重试。控制器不可用时依赖系统当前路由。运行期间按网络变化和原有 30 秒周期复核，动态发现的对端仍只自动加入公网地址。

PBA 和自动修改系统端口范围分别选择启用。EasyTier 2.6.4 的 UDP NAT 类型 6、8、9 触发四个区块的探测。每个区块在两个不同的源端口上分别用同一 UDP 套接字向两个不同 IP 的 STUN 服务发起 Binding 请求。两次均观测到目的地无关的映射时，该区块标为 Cone 候选。CLI 和 GUI 区分超时、证据不足和目的地相关映射。建议命令由本机平台生成。Linux 在用户允许并具有写权限时调整当前网络命名空间内的临时端口范围。正常退出或切网时，仅在系统仍保留本次写入值的情况下恢复原值。[EasyTier NAT 枚举](https://github.com/EasyTier/EasyTier/blob/v2.6.4/easytier/src/proto/common.proto) · [STUN Binding](https://www.rfc-editor.org/rfc/rfc8489.html)

无头设备可在停止守护进程后编辑已有的 `[acceleration]` 表，再启动服务。下例开启探测并保留手动应用范围，`stun_servers` 可指定运营方自有的两个独立 IPv4 STUN 端点。

```toml
[acceleration]
proxy_guard = true
direct_cidrs = ["192.0.2.0/24"]
lan = true
upnp = false
pba = true
auto_port_range = false
```

## LAN 与校内地址

LAN 广播使用 UDP 41109。接收端校验网络密钥派生的 HMAC、来源地址与本机直连网段，并允许双方时钟最多相差 180 秒，再使用对端实际监听的 TCP/UDP 端口。失去信标后租约到期，切网时清理本实例管理的 connector。

两端启用校内加速后，DirectLink 向本地 IGD 申请 180 秒的 TCP/UDP 11010 租约，映射到各自 EasyTier 的实际监听端口。续租和删除都会检查路由器返回的所有者。两端在虚拟网内交换带 HMAC 的元信息，用对端仍在线的实例 ID 校验地址。Zero-TUN 的 TCP 41110 元信息监听器绑定回环，启用此功能后它是 TCP 白名单中的一项。校园 WAN 地址仅用于运行时 connector。设置中的自定义直连网段也可用于公开编址的校园网。已成功交换过地址的设备在切网后若持续收不到对端应答，守护可重启一次本配置所属的 Sidecar 以重新绑定载体。届时原有临时转发需要重新连接。

## 无头安装

安装器使用已有的发布二进制和锁定版本的 Sidecar。用 `--bin-dir` 和 `--sidecar-dir` 可以指定其目录。普通模式运行 Zero-TUN，初次安装可用 `--invite-file` 从受限文件加入现有网络。省略邀请时创建独立网络。

```sh
cargo build --release -p directlinkd
node scripts/fetch-easytier.mjs
scripts/install-linux.sh --dry-run
sudo scripts/install-linux.sh --invite-file /secure/directlink.invite
```

内核 TUN 模式需要提供可达中继的真实 IPv4，可重复传入 `--relay-ip`。下面两条网络地址仅作示例。可使用 `--dns` 指定私有挂载中使用的 DNS 服务器。安装器从实际服务配置读取虚拟网段。

```sh
scripts/install-linux.sh --dry-run --kernel-tun --relay-ip 198.51.100.10 --dns 192.0.2.53
sudo scripts/install-linux.sh --kernel-tun --relay-ip 198.51.100.10 --dns 192.0.2.53
sudo systemctl status directlink.service
sudo scripts/install-linux.sh --uninstall
```

服务使用专用系统账户 `directlink` 和目录 `/var/lib/directlink`。内核模式为 Sidecar 授予 `CAP_NET_ADMIN`，通过 systemd 的独立挂载提供 DNS/NSS 配置。启动和停止钩子增删指定 UID、中继和虚拟网段通向主路由表的规则。安装器在 `/etc/directlink-system` 保存归属记录，卸载会删除服务账户、配置、凭据、托管二进制及本次规则。

## 隔离复测

安装器测试在 Bubblewrap 的私有文件系统和网络命名空间中运行，使用模拟 systemd 与账户工具，调用真实 iproute2。测试把示例服务 UID 映射到该 rootless 命名空间允许的唯一 UID。Linux 联调用独立的 Mihomo 进程、临时 TUN、两个 EasyTier 节点以及模拟 IGD。宿主机的控制器、服务管理器和网络接口均在测试边界之外。

```sh
cargo build -p directlinkd
scripts/test-install-linux.sh
python3 scripts/verify-m3-linux.py --mihomo /path/to/mihomo \
  --sidecars .directlink/easytier/2.6.4/linux-x64
```

## 本轮验证记录

| 验证 | 结果 |
| --- | --- |
| 前端、Rust 静态检查 | pnpm typecheck、pnpm build、cargo fmt、cargo clippy --workspace -- -D warnings 全部通过 |
| Rust 测试 | cargo test --workspace 通过 33 项。额外的私有显示器用例在 Xvfb 单独运行，30 秒到期清理与替换内容保留均通过 |
| 三端工作区 | Linux、Windows GNU、macOS 三个 x86_64 目标均通过 cargo check --workspace --all-targets |
| 真实 Linux 网络组件 | 独立 Mihomo TUN 与 EasyTier 双节点建立 P2P，服务回显通过。配置重载后读回排除列表，原有条目和 TUN 启用状态均保留 |
| 校内发现 | 两个模拟 IGD 确认 TCP/UDP 租约、虚拟网内双向地址交换及退出删除。失联后自动回收本实例的 connector。最后两次完整复测均通过重新发现、地址交换和退出清理 |
| Linux 安装 | 干跑、安装中途失败、升级回滚、重复卸载及命名空间内真实路由规则均通过。单独启动内核 TUN 节点，验证虚拟地址创建和退出回收 |

此前有一次链路恢复后，LAN 已回到 P2P，校内 WAN 元信息在 75 秒内仍未恢复。最后两次完整复测通过，恢复时延仍随链路和 Sidecar 状态变化。

PBA 的四个区块使用 STUN 与内核文件替身验证。真实 CGNAT、校园路由器和 Windows/macOS 原生剪贴板、控制器仍需现场数据。代理控制器缺少原子条件更新接口，用户与守护同时修改同一份 TUN 配置时存在竞争窗口。Linux 自动调参影响同一网络命名空间的其他程序，守护遭强制终止时已写入的临时端口范围可能保留。

## M3 变更文件清单

| 目录 | 文件 |
| --- | --- |
| 项目根 | `Cargo.lock` |
| `crates/directlink-platform/` | `Cargo.toml`、`src/lib.rs`、`src/network.rs`、`src/clipboard.rs`、`src/pba_tuner.rs`、`src/linux_tun.rs`、`src/proxy_guard/mod.rs`、`src/proxy_guard/transport.rs`、`src/windows.rs` |
| `crates/directlink-core/` | `Cargo.toml`、`src/lib.rs`、`src/config.rs`、`src/daemon.rs`、`src/devices.rs`、`src/easytier_cli.rs`、`src/sidecar.rs`、`src/maintenance.rs`、`src/discovery/mod.rs`、`src/discovery/beacon.rs`、`src/discovery/connectors.rs`、`src/discovery/igd.rs` |
| `crates/directlinkd/` | `src/main.rs` |
| `apps/desktop/src/` | `api.ts`、`pages/Settings.tsx`、`pages/Acceleration.tsx`、`pages/Pairing.tsx` |
| `apps/desktop/src-tauri/` | `Cargo.toml`、`src/main.rs`、`src/desktop.rs`、`src/commands.rs` |
| `scripts/` | `install-linux.sh`、`test-install-linux.sh`、`verify-m3-linux.py`、`m3_mock_igd.py` |
| `docs/` | `M3-NETWORK.md` |
