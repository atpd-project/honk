# Tailscale 配置参考

`tailscale { ... }` 以 dae 语法配置纯 Rust、零 TUN 的 Tailscale 与 Headscale 客户端实例。每个实例完全在 honk 用户态运行（`honk-tailscale`：`ts2021` Noise over HTTP/2 控制面、DERP 中继、STUN/Disco 打洞、`gotatun` WireGuard 与 safe-Rust 分片用户态协议栈），不创建内核 `tailscale0` TUN 设备，也不修改宿主路由表。

## 示例

```dae
tailscale {
    ts-home {
        control_url: 'https://controlplane.tailscale.com'
        auth_key: 'tskey-auth-...'
        hostname: 'honk-router'
        ephemeral: false
        accept_routes: true
        exit_node: 'exit-jp'
        advertise_exit_node: false
        advertise_routes: ''
        detour: 'direct'
    }
}

dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        ts_dns: 'tailscale://ts-home'
    }
    routing {
        request {
            qname(suffix: example-tailnet.ts.net) -> ts_dns
            fallback: alidns
        }
    }
}

routing {
    ip(100.64.0.0/10, fd7a:115c:a1e0::/48) -> ts-home
    domain(suffix: example-tailnet.ts.net) -> ts-home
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
| `exit_node` | `omitted`（无） | 可选 Exit Node 对端标识（节点 IP、MagicDNS 域名或短主机名）。仅放行所选节点的默认路由（`0.0.0.0/0`、`::/0`），其余节点默认路由一律拒绝。 |
| `advertise_exit_node` | `false` | 向 tailnet 对端通告默认出口路由（`0.0.0.0/0`、`::/0`）并启用带 `bypass_mark()` 的用户态入站出口转发。 |
| `advertise_routes` | `omitted`（空） | 逗号分隔的子网 CIDR 列表，通过 `Hostinfo.RoutableIPs` 通告给对端并允许对应的用户态入站子网转发。 |
| `detour` | `omitted`（`direct`） | 可选出站标签（`direct`、某个 `node` 或 `group`），用于经代理链建立 TS2021 控制面与 DERP TCP 连接；非直连时会自动禁用直连 UDP STUN/Disco 以防绕过代理。 |

`tailscale { ... }` 中的所有字段在配置重载（`SIGHUP` 或 Native API）时均为 **restart-required**；仅调整 `routing`、`group` 或 `dns.routing` 时，已运行的 Tailscale 引擎、WireGuard 会话与 `honk.db` 持久化密钥保持不变。

## 出站与 Fail-Closed 语义

- 每个 `tailscale` 块会按 `<name>` 合成保留内置出站（例如 `ts-home`）。
- `<name>` 不能与 `node`、`group`、`direct`、`block` 或其他 `tailscale` 实例重名。
- 路由规则（`... -> ts-home`）和显式分组过滤（`filter: name('ts-home')`）可直接引用；未过滤或通配符分组不会意外吸纳 Tailscale 实例。
- **Fail-Closed 启动**：控制面认证与映射异步拉取，不阻塞其他普通代理流量；在收到 `SelfNode` 与节点 `MapResponse` 前，所有指向 `ts-home` 的拨号与健康检查严格失败（fail closed）。控制面连接断开不会停用 tailnet：重连期间已建立的节点仍可使用，只有控制面拒绝本节点注册时拨号才会重新严格失败。
- **Socket 标记隔离**：TS2021、DERP、STUN 与 WireGuard 传输 socket 均携带 honk 的 `bypass_mark()`（`global.so_mark_from_dae`），防止 eBPF 二次捕获造成环路。
- **身份持久化**：非临时实例的 Machine/Node/Disco X25519 密钥持久化于 `<data_dir>/state/honk.db`（`tailscale_state` 表）。
- **状态查询**：启用 `native-api` 时，可通过 `GET /api/v1/x-honk/tailscale` 查看实例就绪态、待授权 `AuthURL`、本地尾网 IP、STUN 观测端点及节点 DERP/直连路径。

## MagicDNS

在 `dns.upstream` 中使用 [`tailscale://<name>`](./dns.md#uri-scheme-与默认值)，并在 `dns.routing.request` 中匹配本 tailnet 的 MagicDNS 后缀（例如 `example-tailnet.ts.net`）或短主机名。该上游解析本节点及其对端，只对自身后缀下的未知名称返回 NXDOMAIN；其他名称（包括其他 tailnet 的 `*.ts.net` 和公开的 Funnel 主机）返回 SERVFAIL，因此不要把整个 `ts.net` 路由给它。MagicDNS 直接查询内存控制面映射（不改写系统 `/etc/resolv.conf`），并将解析出的 `100.64.0.0/10` / `fd7a:115c:a1e0::/48` 地址自动写入 eBPF `DomainRouting` 投影以匹配域名分流。

## 当前范围与非目标

- 有意不创建宿主 `tailscale0` TUN 网卡，也不接管宿主系统 DNS；出站 `exit_node` 与入站 `advertise_exit_node` / `advertise_routes` 均以 `bypass_mark()` 完全在用户态转发。
