# 自建 DirectLink 中继

默认只发布 TCP 8443。EasyTier、可选的 RustDesk 后端和管理端口都位于容器网络内。

## 从首台设备生成私有中继配置

在项目根目录准备二进制。已安装客户端时可直接执行 `directlinkd`。

```sh
node scripts/fetch-easytier.mjs
cargo build --release -p directlinkd
export PATH="$PWD/target/release:$PATH"
directlinkd init --name workstation --relay ws://relay.example.com:8443/easytier
directlinkd relay-config "$HOME/.directlink-relay"
```

将示例域名替换为设备可达的中继地址。命令会在仓库之外创建私有目录并写入 `relay.toml`。中继使用所选网段的第一个主机地址，普通节点从第二个主机地址开始分配。每个配对网络部署一个中继实例。

如果 Docker 在另一台机器上，通过 SSH 传送配置并保留文件权限。以下示例中，登录账户拥有中继配置。

```sh
ssh relay.example.com 'install -d -m 700 "$HOME/.directlink-relay"'
scp -p "$HOME/.directlink-relay/relay.toml" relay.example.com:.directlink-relay/
```

## 启动 Compose

在 Docker 宿主机进入 `deploy/relay`，执行 `cp .env.example .env`。将 `RELAY_CONFIG` 改为宿主机上 `relay.toml` 的绝对路径，将 `RELAY_UID` 和 `RELAY_GID` 填为该文件属主的数值 UID、GID。Compose 以此身份只读挂载文件。`.env` 仅保存路径和部署参数。

```sh
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

公网使用 WSS 时，可在已有 TLS 反向代理后部署复用器。将 `MUX_BIND` 设为 `127.0.0.1`，让代理监听公网 443，保留请求路径和 WebSocket 升级头，设备使用 `wss://relay.example.com/easytier`。EasyTier 2.6.4 的 WSS 客户端接受自签名证书，网络成员鉴权依赖配对密钥。复用器按实际 TCP 对端重建来源地址头，因此经过前置代理时后端记录的是代理地址。

## 配对与 SSH 验证

创建者在终端运行 `directlinkd up` 并保持运行。在另一个终端生成受限的邀请文件，通过受保护的通道发送给新设备，保留 `0600` 或当前用户的 Windows ACL。配对码可重复使用，获得者可以加入整个网络。

```sh
directlinkd pair create --output "$HOME/.directlink-relay/invite.txt"
```

接收设备使用下列命令。交互式 `directlinkd pair join --name laptop` 支持隐藏输入，也可以通过管道传入。接收设备需已启动本机 SSH 服务。

```sh
directlinkd pair join --name laptop --file "$HOME/.directlink-relay/invite.txt"
directlinkd expose enable ssh
directlinkd up
```

在主控设备查询节点，再通过输出的回环端口登录。将 `remote_user` 替换为接收设备的 SSH 账户。

```sh
directlinkd status --json
port=$(directlinkd connect laptop ssh | cut -d: -f2)
ssh -p "$port" remote_user@127.0.0.1
directlinkd disconnect laptop ssh
```

接收端执行 `directlinkd expose disable ssh` 后，新连接会被拒绝。已认证的 SSH 长连接可以继续，需要立即断开时停止接收端守护进程。TCP、UDP 独立应用白名单，最后一项撤销后恢复 `["0"]`。Sidecar 重启后重新执行 `connect` 取得本地端口。自定义服务可在停机时编辑私有 `config.toml`，两端为同一服务名称配置相同端口和协议。

在同一可达局域网，`directlinkd init` 也支持直接配对。未配置中继时，邀请使用创建者的本机 IPv4 和固定监听端口。多网卡或地址转换环境可以用 `pair create --seed tcp://relay.example.com:11010` 指定可达的引导节点和监听端口。

## 可选 RustDesk 入口

将 `RUSTDESK_PUBLIC_HOST` 填为公网域名，再运行 `docker compose --profile rustdesk up -d --build`。客户端需支持 WebSocket 模式并配置该 RustDesk 实例的公钥。复用器接受下列 HTTP/1.1 WebSocket 升级请求。

| 公共路径 | 内部目的地 | 用途 |
| --- | --- | --- |
| `/easytier` 或 `/` | `easytier:11011` | EasyTier |
| `/ws/id` | `hbbs:21118` | RustDesk ID 服务 |
| `/ws/relay` | `hbbr:21119` | RustDesk 中继 |

原生 RustDesk ID/relay 的二进制 TCP 和 UDP 协议需要单独的监听入口。本机 RustDesk 直连服务可以通过 `directlinkd connect <peer> rustdesk` 转发，接收端需启用对应服务和本机 RustDesk 直连功能。

## 运行边界与停止

复用器限制首部为 8 KiB，读取首部和连接后端各有 5 秒总期限，双向空闲 5 分钟时回收连接。并发上限默认 64，可调整为 1–128。Compose 为复用器设置 96 MiB 内存和 280 个 PID 的上限。中继配置文件原子替换后，执行 `docker compose up -d --force-recreate easytier` 重新挂载。

```sh
docker compose --profile rustdesk down
```

普通 `down` 保留 RustDesk 的密钥和数据库卷。凭据及本机访问权限见[安全说明](SECURITY.md)。
