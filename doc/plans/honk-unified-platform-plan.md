# `honk` 全平台一体化架构演进计划（Client · Server · Endpoint · Windows）

## 1. 愿景与核心原则

将 `honk` 演进为类似 `meow-rs` / `sing-box` 的**单仓库、单程序、全平台网络引擎**——同时覆盖 **客户端透明代理**、**海外 VPS 多协议服务端**、**双向组网 Endpoint** 以及 **Windows 桌面端**，最终取代维护多套独立程序（如单独维护 `shoes`）。

### 五条架构红线
1. **全栈单一密码库（BoringSSL 5.2 + `quinn`）**：绝不引入双份运行时 TLS 库（`rustls` 仅保留在 `dev-dependencies` 做互通测试）。客户端、服务端、QUIC、AEAD、mTLS 全部共享同一份 BoringSSL 5.2，守住体积与性能优势。
2. **Cargo Feature 严格裁切，零相互拖累**：
   - Android / 软路由纯客户端构建不编入任何 `server` 代码（保持 `~26 MiB` / `~40 MiB` 内存）；
   - 海外 VPS 纯服务端构建不编入 `ebpf` / `nfqueue` / `clash-api`（预计 `~18–20 MiB`）；
   - 软路由一体机可按需开启 `ebpf,server,endpoint`。
3. **100% 向下兼容现有 `.dae` 配置与协议**：现有 15 种出站协议、订阅解析、Native API、43 工具 MCP 与 `zashboard` 零破坏。
4. **复用现有高优底座**：协议编解码复用 `honk-outbound` 抽出的共享 codec；L3→L4 协议栈统一复用 `honk-tailscale` 的分片零 TUN **`ShardedNetstack`**（TCP+BBR / UDP）。
5. **渐进式可交付**：每一期都能独立编译、通过 CI 与第三方互通测试并直接上线使用，不搞大爆炸式重写。

---

## 2. 目标架构与 Crate / Feature 布局

```mermaid
flowchart TD
    CFG["honk-config (.dae: global / node / group / routing / inbound / endpoint)"]
    CORE["honk-core (Router · DNS · Native API · MCP · Lifecycle)"]
    OUT["honk-outbound (15+ 出站 · BoringSSL 5.2 · quinn · 共享 Wire Codec)"]
    IN["honk-inbound [feature: server] (多协议服务端入站)"]
    EP["honk-tailscale + Endpoint 适配 [feature: endpoint] (ShardedNetstack · gotatun · MASQUE/WARP)"]
    EBPF["honk-ebpf + honk-nfqueue [feature: ebpf, Linux/Android]"]
    WIN["honk-wintun [feature: windows-tun, Windows] (wintun.dll · iphlpapi)"]

    CFG --> CORE
    EBPF --> CORE
    WIN --> CORE
    IN --> CORE
    EP <--> CORE
    CORE --> OUT
    IN -.共享 codec/BoringSSL.-> OUT
    EP -.复用 ShardedNetstack.-> OUT
```

### 编译形态矩阵

| 目标形态 | 平台 | Feature 组合 | 典型场景 | 预期二进制 |
|---|---|---|---|---:|
| **Client (eBPF)** | Linux / Android | `ebpf,jemalloc,rprx,native-api` | 手机 Root / 软路由透明代理 | `~26 MiB` |
| **Server (VPS)** | Linux (musl) | `server,jemalloc,rprx,native-api` | 海外 VPS 服务端 + WARP/WG 落地 | `~18–20 MiB` |
| **All-in-One** | Linux 软路由 | `ebpf,server,endpoint,jemalloc,rprx,native-api` | 软路由透明代理 + 入站 + 双向组网 | `~28 MiB` |
| **Desktop** | Windows x64/arm64 | `server,endpoint,windows-tun,native-api` | Windows 桌面代理 / Wintun 全局 / 组网 | `~22–25 MiB` |

---

## 3. 配置语法设计（向下兼容 `.dae`）

保留现有 `global` / `node` / `group` / `routing` / `dns` / `tailscale` 语法不变，新增 `inbound` 和 `endpoint` 两个顶级配置块：

```dae
# 1. 多协议服务端入站（VPS / 软路由 / Windows 本地代理共用）
inbound {
    mixed_local {
        type: mixed
        listen: '127.0.0.1:7890'
    }
    ss_in {
        type: ss
        listen: '0.0.0.0:18388'
        method: 'aes-128-gcm'
        password: 'xxx'
        udp: true
    }
    hy2_in {
        type: hysteria2
        listen: '0.0.0.0:18443'
        password: 'xxx'
        tls_cert: '/etc/honk/cert.pem'
        tls_key: '/etc/honk/key.pem'
    }
    vless_reality {
        type: vless
        listen: '0.0.0.0:443'
        uuid: 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
        flow: 'xtls-rprx-vision'
        reality_private_key: '...'
        reality_short_id: '01234567'
        reality_dest: 'www.apple.com:443'
    }
}

# 2. 双向组网与落地 Endpoint（现有 tailscale {} 自动兼容为 endpoint）
endpoint {
    warp_masque {
        type: masque
        warp: true
        server: '162.159.198.2:443'
        address: '172.16.0.2/32, 2606:4700:110::2/128'
        warp_private_key: '...'
        warp_peer_public_key: '...'
        mtu: 1280
    }
    home_wg {
        type: wireguard
        listen_port: 51820
        private_key: '...'
        address: '10.66.0.1/24'
        advertise_routes: '192.168.1.0/24'
        system: false   # false=零 TUN ShardedNetstack; true=可选系统 TUN
    }
}

# 3. 统一路由：VPS 服务端入站流量直接复用 Router 分流到直连或 WARP 落地
routing {
    domain(geosite:openai, geosite:netflix) -> warp_masque
    fallback: direct
}
```

---

## 4. 四期渐进式落地路线

### Phase 1：服务端骨架 + 主力协议 MVP（目标：跑通 VPS 生产可用闭环）
- **配置与核心解耦**：
  - `honk-config` 新增 `inbound { ... }` Schema、解析器与校验；
  - `honk-core` 允许在无 `lan_interface`/`wan_interface`（纯服务端模式）下启动，跳过 eBPF/NFQUEUE 初始化；
  - `honk-core` 抽出统一的 `InboundDispatcher`（接收 `(TcpStream | UdpSession, TargetAddr, InboundMeta)`，直接喂入 `Router` → `Outbound` + 接入 `ConnectionTracker` / Native API / MCP）。
- **新增 `crates/honk-inbound`（受 `server` feature 门控）**：
  - **Mixed (`SOCKS5 + HTTP`)**：为软路由、Windows 和本地调试提供标准代理端口；
  - **Shadowsocks (AEAD + SS2022)**：复用 `honk-outbound` 的 BoringSSL AEAD + `sendmmsg` 编解码；
  - **Hysteria2 服务端**：基于 `quinn` + BoringSSL 服务端（ALPN `h3` + HTTP/3 认证 + QUIC Datagram UDP）；
  - **VLESS (TLS + Vision) 服务端**：基于 BoringSSL TLS 服务端 + 共享 Vision 帧状态机（支持 `direct copy` 零拷贝转发）。
- **验证门禁**：
  - `honk` 客户端 ↔ `honk` 服务端 loopback 集成测试；
  - 第三方客户端（`sing-box` / `xray`）连 `honk` 服务端互通测试；
  - `stress-compare` 新增 `honk server` 对比 `shoes`，验证吞吐不低于 `shoes`。

### Phase 2：主力全覆盖 + Cloudflare WARP MASQUE 落地（目标：完全替代 `shoes`）
- **Snell v4 / v6 服务端（含 `sudoku_mask`）**：抽共享 codec，补齐服务端握手与 UDP 转发。
- **VLESS REALITY 服务端 & ShadowTLS 服务端（纯 BoringSSL 路线）**：
  - 参考 `meow-rs` 的 `reality_hello.rs` + `reality_server.rs`，纯 Rust 解析 ClientHello、校验 X25519 + short_id + auth tag；
  - 合法客户端切入 BoringSSL 服务端握手，非法探测零拷贝透传回落到 `reality_dest` 伪装网站（不引入 `rustls`）。
- **Trojan / TUIC / AnyTLS 服务端**：按需补齐剩余常用入站协议。
- **Cloudflare WARP MASQUE 出站（对齐 `reF1nd-testing`）**：
  - `honk-outbound` 增加 BoringSSL mTLS 客户端证书支持；
  - 新增 `warp_tls`：解析 ECDSA P-256 私钥，内存自动签发 24h 自签 mTLS 证书并在过期前 1h 自动轮换 + `peer_public_key` SPKI SHA-256 固定校验；
  - `masque` 增加 `warp` 模式：`cf-connect-ip` 握手、默认 SNI/Authority/`/` 路径、同端点 H3 → H2 自动回退、静态 `address` 直启、QUIC `DatagramTooLargeError` → ICMP PTB；
  - `honk-tool` 新增 `honk-tool warp register` 一键向 Cloudflare 注册并生成 `warp_masque` 配置块（支持 WARP+ `--license` 与 Zero Trust `--jwt`）。
- **验证门禁**：VPS 实测 `honk (Android/软路由) → honk (VPS 服务端) → WARP MASQUE 落地`，正式退休 `shoes`。

### Phase 3：双向 Endpoint 体系（目标：替代 WireGuard / 自建组网）
- **统一 Endpoint 抽象**：将现有 `tailscale { ... }` 抽象为通用 `Endpoint` 接口（出站拨号 + 入站流量注入 `InboundDispatcher` + 路由表宣告 `advertise_routes`）。
- **WireGuard 双向 Endpoint**：基于已有 `gotatun` + `ShardedNetstack`，支持多 Peer 接入、子网互访、零 TUN 默认模式。
- **MASQUE 服务端 + 双向 Endpoint**：补齐 `masque-server`（支持 H3/H2/H1 服务端与动态地址分配）及 `masque` 客户端双向 `advertise_routes`。
- **可选系统 TUN（`system: true`）**：Linux 下按需挂载 `/dev/net/tun` 暴露真实网卡（支持宿主机直接 `ping` / 走内核路由）。

### Phase 4：Windows 全平台支持（目标：单文件 `honk.exe`）
- **Phase 4A — 编译打通 + Mixed/Server/Endpoint**：
  - 清理 `honk-core` / `honk-outbound` 中所有裸 `unix`/`linux` 调用，隔离到 `#[cfg(target_os = "linux")]` / `#[cfg(unix)]` 模块（`ebpf`、`nfqueue`、`daens`、`netlink`、`sysctl`、`nix`、`libsystemd`）；
  - Windows 内存分配器切为系统默认或 `mimalloc`；
  - 实现 Windows 出口网卡绑定（`IP_UNICAST_IF` 替代 `SO_BINDTODEVICE`）；
  - 新增 GitHub Actions `windows.yml`（`windows-latest` + MSVC + CMake + Ninja + NASM + LLVM），产出 `honk-windows-x86_64.exe`。
- **Phase 4B — Windows 全局透明代理（Wintun TUN）**：
  - 新增 `crates/honk-wintun`（通过 `include_bytes!` 内嵌对应架构的官方 WHQL 签名 `wintun.dll` 实现单文件零外部依赖：启动时优先加载同目录 `wintun.dll` 便于覆盖，否则按 SHA-256 校验自动释放至 `%LOCALAPPDATA%\honk\wintun.dll` 后加载，兼顾杀软友好；同时封装虚拟网卡 IP/DNS 配置、`iphlpapi` 路由管理与防回环）；
  - L3 原始 IP 包直接喂入 `ShardedNetstack` → `Router`；
  - 接入 `GetExtendedTcpTable` / `GetExtendedUdpTable` 实现 Windows 按进程名分流（`pname(...)` 规则与 Linux 保持一致）。

---

## 5. 风险与应对

| 风险 | 影响 | 缓解策略 |
|---|---|---|
| 服务端代码导致客户端体积膨胀 | Android/软路由包变大 | 严格用 `#[cfg(feature = "server")]` 隔离，CI 增加纯客户端二进制体积红线检查（≤ 27 MiB） |
| BoringSSL 路线实现 REALITY 服务端复杂度 | 握手边界容易出微妙 bug | 直接复用 `xray`/`sing-box` 官方客户端做端到端 interop 矩阵 + 抓包比对 |
| Windows `boring-sys` 构建环境复杂 | 本地难复现 | 全部在 GitHub Actions `windows-latest` 固定版本缓存构建，不要求开发者本机配 MSVC/NASM |
| 与上游 `daeuniverse/honk` 同步冲突 | 长期 merge 成本高 | 新增代码尽量放在独立 crate（`honk-inbound`、`honk-wintun`），`honk-core` 只留极薄的适配胶水层 |

---

## 6. 建议的第一步

确认本计划后，建议按以下顺序启动：
1. 将本计划提交到 `origin/android` 的 `doc/plans/honk-unified-platform-plan.md`；
2. 立即启动 **Phase 1**：先落盘 `honk-config` 的 `inbound {}` 语法 + `crates/honk-inbound`（`mixed` + `ss` + `hysteria2` + `vless`）+ `InboundDispatcher`。
