# Tailscale 配置参考

`endpoints` 中 `"type": "tailscale"` 的条目以 JSON 配置纯 Rust、零 TUN 的 Tailscale 与 Headscale 客户端实例，`tag` 是实例名。每个实例完全在 honk 用户态运行（`honk-tailscale`：`ts2021` Noise over HTTP/2 控制面、DERP 中继、STUN/Disco 打洞、混合 ML-KEM-768 / 经典 WireGuard 与 safe-Rust 分片用户态协议栈），不创建内核 `tailscale0` TUN 设备，也不修改宿主路由表。

## 示例

```json
{
  "endpoints": [
    {
      "type": "tailscale",
      "tag": "ts-home",
      "control_url": "https://controlplane.tailscale.com",
      "auth_key": "tskey-auth-...",
      "hostname": "honk-router",
      "ephemeral": false,
      "accept_routes": true,
      "exit_node": "exit-jp",
      "advertise_exit_node": false,
      "advertise_routes": [],
      "advertise_tags": [
        "tag:honk",
        "tag:router"
      ],
      "detour": "direct"
    }
  ],
  "dns": {
    "servers": [
      {
        "tag": "alidns",
        "type": "udp",
        "server": "223.5.5.5",
        "server_port": 53
      },
      {
        "tag": "ts_dns",
        "type": "tailscale",
        "server": "ts-home"
      }
    ],
    "rules": [
      {
        "domain_suffix": [
          "example-tailnet.ts.net"
        ],
        "server": "ts_dns"
      }
    ],
    "final": "alidns"
  },
  "route": {
    "rules": [
      {
        "ip_cidr": [
          "100.64.0.0/10",
          "fd7a:115c:a1e0::/48"
        ],
        "outbound": "ts-home"
      },
      {
        "domain_suffix": [
          "example-tailnet.ts.net"
        ],
        "outbound": "ts-home"
      }
    ]
  }
}
```

## 字段

| 键 | 默认值 | 含义 |
| --- | --- | --- |
| `control_url` | `'https://controlplane.tailscale.com'` | 协调服务器地址（`http://` 或 `https://`）；自建 Headscale 时填服务端 URL。 |
| `auth_key` | `omitted`（无） | 预认证密钥（`tskey-auth-...`）。未配置时若尚未授权，honk 会非阻塞启动并通过警告日志输出交互式登录 `AuthURL`。 |
| `hostname` | `omitted`（`<主机名>-<实例名>`） | 向协调服务器注册的节点主机名。 |
| `ephemeral` | `false` | 为 `true` 时每次启动仅在内存中生成临时密钥（不写入 `honk.db` 的 `tailscale_state`），并注册为临时节点。 |
| `accept_routes` | `false` | 是否将对端通告的非默认子网路由纳入实例的 `AllowedIPs`。 |
| `exit_node` | `omitted`（无） | 可选 Exit Node 对端标识（节点 IP `100.x.y.z` / `fd7a:...`、MagicDNS FQDN 或短主机名）。必须唯一匹配一个通告默认路由（`0.0.0.0/0`、`::/0`）的节点：若多个节点共享同一短主机名则不会选中。其他节点的默认路由一律拒绝，且目标 Exit Node 离线时依赖它的拨号会立即失败。不可与 `advertise_exit_node` 同时配置。 |
| `advertise_exit_node` | `false` | 向 tailnet 对端通告默认出口路由（`0.0.0.0/0`、`::/0`）并转发其流量（见[入站转发](#入站转发)）。不可与 `exit_node` 同时配置。 |
| `advertise_routes` | `omitted`（空） | 子网 CIDR 列表（JSON 数组），通过 `Hostinfo.RoutableIPs` 通告给对端并转发其流量（见[入站转发](#入站转发)）。 |
| `advertise_tags` | `omitted`（空） | Tailscale ACL 标签（JSON 数组）（`tag:<name>`），在注册和映射协商时通过 `Hostinfo.RequestTags` 提交。最多 64 个不重复标签，每个最长 128 字节。 |
| `detour` | `omitted`（`direct`） | 可选出站标签（`direct`、某个 `node` 或 `group`），用于经代理链建立 TS2021 控制面与 DERP TCP 连接；非直连时会自动禁用直连 UDP STUN/Disco 以防绕过代理。 |

Tailscale endpoint 的所有字段在配置重载（`SIGHUP` 或 Native API）时均为 **restart-required**；仅调整路由规则、组或 DNS 规则时，已运行的 Tailscale 引擎、WireGuard 会话与 `honk.db` 持久化密钥保持不变。不重启的情况下，也可以通过 [Tailscale Native API](./api.md#tailscale-状态) 与 [`honk-box api tailscale`](./cli.md#api-tailscale原-tailscale)（原 `honk-tool tailscale`，已并入唯一的 `honk-box` 二进制）动态切换 `exit_node` 或触发密钥重新认证。

## 出站与 Fail-Closed 语义

- 每个 Tailscale endpoint 会按其 `tag` 合成保留内置出站（例如 `ts-home`）。
- `tag` 不能与节点、组、`direct`、`block` 或其他 Tailscale endpoint 重名。
- 路由规则（`"outbound": "ts-home"`）和显式分组过滤（`name('ts-home')`）可直接引用；未过滤或通配符分组不会意外吸纳 Tailscale 实例。
- **Fail-Closed 启动**：控制面认证与映射异步拉取，不阻塞其他普通代理流量；在收到 `SelfNode` 与节点 `MapResponse` 前，所有指向 `ts-home` 的拨号与健康检查严格失败（fail closed）。控制面连接断开不会停用 tailnet：重连期间已建立的节点仍可使用，只有控制面拒绝本节点注册时拨号才会重新严格失败。
- **Socket 标记隔离**：TS2021、DERP、STUN 与 WireGuard 传输 socket 均携带 honk 的 `bypass_mark()`（`global.so_mark_from_dae`），防止 eBPF 二次捕获造成环路。
- **身份持久化与密钥轮换**：非临时实例的 Machine/Node/Disco X25519 密钥持久化于 `<data_dir>/state/honk.db`（`tailscale_state` 表）。当协调服务器回报 `NodeKeyExpired` 或接近 `SelfNode.KeyExpiry`（以及手动触发 `reauth`）时，honk 会轮换 `NodeKey`、在 TS2021 重新注册时提交 `OldNodeKey`、更新运行中的 WireGuard/DERP 会话，并在非临时实例下持久化新密钥。
- **可观测性与运行时控制**：启用 `native-api` 时，可通过 [`GET /api/v1/x-honk/tailscale`](./api.md#tailscale-状态) 查看实例就绪态、待授权 `AuthURL`、本地尾网 IP、STUN 观测端点及节点 DERP/直连路径；`PUT /api/v1/x-honk/tailscale/{name}/exit-node` 与 `POST /api/v1/x-honk/tailscale/{name}/reauth` 可在运行时切换 `exit_node` 或触发密钥轮换。

## 入站转发

配置 `advertise_exit_node` 或 `advertise_routes` 后，尾网对端可以通过本节点转发流量：

- **Tailnet ACL**：honk 会对每一条新建入站 TCP 连接与 UDP 流强制执行协调服务器下发的数据包过滤器（`MapResponse.PacketFilter` / `PacketFilters`）。在收到控制面过滤器前，入站流默认拒绝。
- **路由规则**：入站转发的 TCP 连接按与普通 honk 流量相同的规则路由，适用 `route.rules`、`must`/`block`、策略组与代理节点，并按目的地址匹配（规则无法读取对端源地址）。入站转发的 UDP 仅在规则匹配到 `direct` 时发出；被路由到代理或策略组的 UDP 会被丢弃。
- **永不转发的目标**：无论配置如何通告，loopback、未指定地址、link-local、组播/广播、IPv4-mapped IPv6 与 honk 内部 `fd00:686f:6e6b::/64` 地址段永不转发，对端无法借此访问路由器的本地 loopback 服务（如 Clash API 或 Native API）。
- 目标为本节点自身尾网 IP 的流量不会转发到宿主服务。
- 容量上限：每个实例最多 1024 条并发入站转发 TCP 连接、512 条 UDP 流（任一方向空闲 60 s 后过期）。

## MagicDNS

在 `dns.servers` 中声明 `"type": "tailscale"`、`"server": "<name>"` 的条目（见 [DNS 参考](./dns.md#uri-scheme-与默认值)），并在 `dns.rules` 中匹配本 tailnet 的 MagicDNS 后缀（例如 `example-tailnet.ts.net`）或短主机名。该上游解析本节点及其对端，只对自身后缀下的未知名称返回 NXDOMAIN；其他名称（包括其他 tailnet 的 `*.ts.net` 和公开的 Funnel 主机）返回 SERVFAIL，因此不要把整个 `ts.net` 路由给它。MagicDNS 直接查询内存控制面映射（不改写系统 `/etc/resolv.conf`），并将解析出的 `100.64.0.0/10` / `fd7a:115c:a1e0::/48` 地址自动写入 eBPF `DomainRouting` 投影以匹配域名分流。

## 当前范围与非目标

### 有意为之的非目标

- **不接管宿主 TUN 或系统 DNS**：honk 永不创建内核 `tailscale0` 网卡、不改写宿主路由表，也不修改 `/etc/resolv.conf`。出站（`exit_node`）与入站（`advertise_exit_node` / `advertise_routes`）转发均完全在 honk 用户态完成。

### 尚未实现

- **运行时修改 `advertise_*` 或实例拓扑**：暂不支持在不重启的情况下动态增删 Tailscale endpoint 或修改 `advertise_exit_node` / `advertise_routes` / `advertise_tags`（endpoint 字段仍为 `restart-required`，运行时修改涵盖 `exit_node` 与 `reauth`）。
- **Capability ACL 与宿主服务暴露**：控制面 `PacketFilter` / `PacketFilters` 已强制生效（见[入站转发](#入站转发)），但 `cap:` 选择器与对端 capability 授权暂不匹配任何规则；以 honk 宿主自身尾网 IP 为目标的入站服务、Taildrop、Tailscale SSH、Serve 与 Funnel 尚未实现。
- **Web UI 面板**：外部 `doona` UI 面板独立维护于本仓库之外。
- **真实上游 Tailscale/Headscale 端到端测试**：CI 已离线验证回环 TS2021/DERP/STUN、`gotatun` + `stack_go`、`exit_node`/入站转发、密钥轮换、Android 与 eBPF VM；针对真实线上协调服务器的自动化互通测试暂未接入。

关于控制面、WireGuard、分片用户态协议栈与安全边界细节，请参阅 [Tailscale 架构设计](../../en/design/tailscale.md)。
