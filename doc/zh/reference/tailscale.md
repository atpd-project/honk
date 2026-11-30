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
            qname(suffix: ts.net) -> ts_dns
            fallback: alidns
        }
    }
}

routing {
    ip(100.64.0.0/10, fd7a:115c:a1e0::/48) -> ts-home
    domain(suffix: ts.net) -> ts-home
}
```

## 字段

| 键 | 默认值 | 含义 |
| --- | --- | --- |
| `control_url` | `'https://controlplane.tailscale.com'` | 协调服务器地址（`http://` 或 `https://`）；自建 Headscale 时填服务端 URL。 |
| `auth_key` | `omitted`（无） | 预认证密钥（`tskey-auth-...`）。未配置时若尚未授权，honk 会非阻塞启动并通过警告日志输出交互式登录 `AuthURL`。 |
| `hostname` | `omitted`（`<主机名>-<实例名>`） | 向协调服务器注册的节点主机名。 |
| `ephemeral` | `false` | 为 `true` 时每次启动仅在内存中生成临时密钥（不写入 `honk.db` 的 `tailscale_state`），并注册为临时节点。 |
| `accept_routes` | `false` | 是否将对端通告的子网路由纳入实例的 `AllowedIPs`。 |
| `detour` | `omitted`（`direct`） | 可选出站标签（`direct`、某个 `node` 或 `group`），用于经代理链建立 TS2021 控制面与 DERP TCP 连接；非直连时会自动禁用直连 UDP STUN/Disco 以防绕过代理。 |

`tailscale { ... }` 中的所有字段在配置重载（`SIGHUP` 或 Native API）时均为 **restart-required**；仅调整 `routing`、`group` 或 `dns.routing` 时，已运行的 Tailscale 引擎、WireGuard 会话与 `honk.db` 持久化密钥保持不变。

## 出站与 Fail-Closed 语义

- 每个 `tailscale` 块会按 `<name>` 合成保留内置出站（例如 `ts-home`）。
- `<name>` 不能与 `node`、`group`、`direct`、`block` 或其他 `tailscale` 实例重名。
- 路由规则（`... -> ts-home`）和显式分组过滤（`filter: name('ts-home')`）可直接引用；未过滤或通配符分组不会意外吸纳 Tailscale 实例。
- **Fail-Closed 启动**：控制面认证与映射异步拉取，不阻塞其他普通代理流量；在收到 `SelfNode` 与节点 `MapResponse` 前，所有指向 `ts-home` 的拨号与健康检查严格失败（fail closed）。
- **Socket 标记隔离**：TS2021、DERP、STUN 与 WireGuard 传输 socket 均携带 honk 的 `bypass_mark()`（`global.so_mark_from_dae`），防止 eBPF 二次捕获造成环路。
- **身份持久化**：非临时实例的 Machine/Node/Disco X25519 密钥持久化于 `<data_dir>/state/honk.db`（`tailscale_state` 表）。
- **状态查询**：启用 `native-api` 时，可通过 `GET /api/v1/x-honk/tailscale` 查看实例就绪态、待授权 `AuthURL`、本地尾网 IP、STUN 观测端点及节点 DERP/直连路径。

## MagicDNS

在 `dns.upstream` 中使用 [`tailscale://<name>`](./dns.md#uri-scheme-与默认值)，并在 `dns.routing.request` 中匹配 `.ts.net` 或 tailnet 搜索后缀短主机名。MagicDNS 直接查询内存控制面映射（不改写系统 `/etc/resolv.conf`），并将解析出的 `100.64.0.0/10` / `fd7a:115c:a1e0::/48` 地址自动写入 eBPF `DomainRouting` 投影以匹配域名分流。

## 当前范围与非目标

- 当前版本暂不支持作为 Exit Node 转发公网出口路由（`0.0.0.0/0`），亦不支持向对端通告入站 Subnet Router（`AdvertiseRoutes`）。
- 有意不创建宿主 `tailscale0` TUN 网卡，也不接管宿主系统 DNS。
