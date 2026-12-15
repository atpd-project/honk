# honk (`dev`) 对齐 sing-box 协议族规划

Status date: 2026-12-15
Baseline: `honk` `dev` (`a588023f`) vs `sing-box` (`v1.15.0-beta.1` / `testing-ebpf`)

## 定位与基本原则

1. **综合性代理与网络内核**：基于 `dev` 已落地的 `honk-inbound`、`EndpointServer` 与 `honk-wintun`，统一支持出站（Outbound）、入站（Inbound）、双向 L3 Endpoint、透明代理与系统服务。
2. **剔除过时淘汰协议（Won't-Do）**：明确不做 `shadowsocksr`、Shadowsocks 遗留流加密（`rc4-md5`、`aes-*-cfb`、`aes-*-ctr`、`chacha20-ietf`、`xchacha20`）、VMess 非 AEAD（`alterId > 0`）、`hysteria` v1、`shadowtls` v1/v2、`snell` v1/v2。仅在配置/订阅导入遇到时给出清晰拒绝诊断。
3. **重型 VPN 与外部守护进程协议放入远期**：`ikev2`、`openconnect`、`openvpn`、`tor`、`ssh`、`tailcat`、`bridge`、`usbip` 等列入 Phase 5，全部以独立 Cargo feature 隔离。
4. **纳入 FakeIP 与统一 TUN Inbound**：正式支持 FakeIP 分配、SQLite 持久化与数据面反查还原，并将现有 `honk-wintun` 经验收编为跨平台统一 `tun` Inbound。

---

## 1. `dev` 分支现状与真实缺口

### 1.1 `dev` 已有基础
- **出站（`honk-outbound`）**：`direct`、`block`、`socks5`、`http` (H1/H2)、`shadowsocks` (AEAD + SS2022 + `simple-obfs` + `shadow-tls` v3)、`trojan`、`vmess` (AEAD + UoT v2/XUDP)、`vless` (Vision + Encryption + Mux.Cool + H2 + XUDP/UoT)、`hysteria2`、`tuic` (v5)、`juicity`、`anytls`、`snell` (v3–v6 + QUIC proxy)、`naive` (H2)、`shadowtls` (v3)、`wireguard`、`masque` (RFC 9484 CONNECT-IP + Cloudflare WARP [warp_tls.rs](crates/honk-outbound/src/proxy/masque/warp_tls.rs))、`tailscale`、`chain`。
- **入站（[honk-inbound/src/lib.rs](crates/honk-inbound/src/lib.rs)）**：`mixed`（单端口 SOCKS5 + HTTP）、`ss`（AEAD + SS2022 TCP/UDP 多用户）、`hysteria2`（QUIC/H3 多用户）、`vless`（TCP/UDP + TLS + [REALITY Server](crates/honk-inbound/src/reality.rs) + Vision + XUDP `CMD_MUX 0x03`）、`trojan`（TLS TCP/UDP）、`snell`（v4 & v6 TCP）、`shadowtls`（v3）、Linux `splice(2)` 零拷贝泵。
- **双向 Endpoint（[honk-inbound/src/endpoint.rs](crates/honk-inbound/src/endpoint.rs)）**：`wireguard`（多 peer `gotatun` + `ShardedNetstack`）、`masque`（RFC 9484 `CONNECT-IP` HTTP/3 server）。
- **Windows TUN（[honk-wintun/src/lib.rs](crates/honk-wintun/src/lib.rs)）**：`wintun.dll` L3 TUN 桥接 `ShardedNetstack` + `InboundRouter`。

### 1.2 相对于 `sing-box` 的真实缺口
- **入站架构与传输盲区**：
  - [routing.rs](crates/honk-config/src/routing.rs) 尚未支持 `inbound(...)` / `inbound_type(...)` / `auth_user(...)` 路由匹配，`InboundMeta` 暂未透传认证用户名。
  - [inbound.rs](crates/honk-config/src/inbound.rs) 缺少通用 `transport` / `multiplex` / 服务端 TLS（ECH Server、mTLS、ALPN）嵌套字段；`vless`/`trojan`/`ss` 入站目前仅支持裸 TCP/TLS/REALITY，不支持 `ws`/`grpc`/`httpupgrade`/`http`/`xhttp` 与服务端 Multiplex 解复用。
  - `hysteria2` 入站缺 `salamander`、`gecko` 与 `masquerade`；`shadowtls` 入站缺 `handshake_for_server_name` / `strict_mode` / `wildcard_sni`；`snell` 入站缺 v5 与 v6 QUIC proxy UDP；`mixed` 缺 SOCKS4/4a 与独立 `socks`/`http` 区分。
- **缺失的现代入站类型**：`vmess`、`tuic` (v5)、`anytls`、`naive` (H2/H3)、跨平台统一 **`tun`**、`redirect`、独立 `tproxy`、`direct`。
- **出站与安全子特性**：`global.tls_fragment` 只解析未接线；`socks4://`/`socks4a://` 只解析未拨号；NaiveProxy/HTTP 出站缺 HTTP/3；缺 V2Ray `http` 传输、Multiplex `brutal`、VMess/VLESS `packetaddr`、VMess `global_padding`/`authenticated_length`、TUIC `udp_over_stream`、MASQUE `plain` H2/`address_mode`/`advertise_routes`、TLS mTLS/自定义 CA/`disable_sni`/min-max version/`cipher_suites`/多浏览器 uTLS、SS `aes-192-gcm`/`xchacha20-ietf-poly1305` 与内建 `v2ray-plugin`、Hy2 `gecko`/`bbr_profile`。
- **DNS 缺口**：缺 `fakeip`、`local`、`resolved`、`dhcp`、`mdns`、`group`、DoH `GET` 与自定义 headers。

---

## 2. 关键技术设计要点

### 2.1 FakeIP 持久化与数据面协同（参考 `sing-box` `dns/transport/fakeip`）
1. **地址池与游标管理**：
   - 维护 IPv4（默认 `198.18.0.0/15`）与 IPv6（默认 `2001:2::/48`）池，要求主机位 `>= 2`；分配跳过网络地址与广播地址，池满后安全回绕并清理被覆盖 IP 的旧反向映射。
   - 并发分配采用 singleflight 去重，避免同一域名并发查询分配多个 FakeIP。
   - 采用与 `sing-box` 相同的**批量步长预留（`reservedStep`，例如 1024）**降低高频写入放大：仅当游标跨越预留窗口或关闭刷盘时推进持久游标，重启用恢复游标跳过潜在重叠段。
2. **SQLite 持久化（复用 [state.rs](crates/honk-core/src/state.rs) `honk.db`）**：
   - 新增 `fakeip_meta`（`inet4_range`、`inet6_range`、`inet4_current`、`inet6_current`）与 `fakeip_entries`（`ip`、`domain`、`is_ipv6`、`updated_at`）。
   - 启动加载 `fakeip_meta` 时校验配置 CIDR Range 是否一致：**一致则恢复游标与双向映射；Range 变更则重置池并清空旧表**。
   - 受 `experimental.cache_file.store_fakeip` 控制，关闭时退化为纯内存映射；同时接通 Clash API `/cache/fakeip/flush`。
3. **DNS 与多入口反查闭环**：
   - `dns.routing` 支持 `-> fakeip` 动作；局域网/直连/节点自身域名配置排除。
   - `honk-inbound`、`tun`、eBPF/TProxy 在路由匹配与拨号前检测目标 IP 是否属于 FakeIP CIDR：命中则反查域名注入路由与拨号上下文。
   - eBPF TC 与 `tun` 支持 `fakeip_icmp`（ICMP Echo 本地代答）。

### 2.2 统一 TUN Inbound 设计（参考 `sing-box` `option/tun.go` + `protocol/tun`）
将当前独立的 [honk-wintun](crates/honk-wintun/src/lib.rs) 经验抽象为统一 `InboundType::Tun`：
1. **统一配置模型（`honk-config`）**：
   - 核心字段：`interface_name`、`mtu`、`address`（IPv4/IPv6 CIDR）、`auto_route`、`strict_route`、`route_address` / `route_exclude_address`、`dns_mode`（`disabled` / `native` / `hijack`）、`dns_address`、`udp_timeout`、`udp_nat_max`。
   - 策略过滤：`include_interface` / `exclude_interface`、`include_uid` / `exclude_uid`、`include_package` / `exclude_package`、`netns`（Linux）。
2. **分层执行架构（`honk-tun` / `honk-inbound`）**：
   - **L3 驱动适配层**：Windows 复用 `honk-wintun`（`wintun.dll` + `RouteGuard`）；Linux 使用 `/dev/net/tun` + Netlink 路由配置（以及 `auto_redirect` 衔接）；macOS 使用 `utun` + BSD 路由表；Android 支持由宿主页注入 `VpnService` tun fd（跳过特权设备创建）。
   - **用户态协议栈层**：统一接入 `honk-tailscale` 的 `ShardedNetstack`（分片 `L3PacketSink`、TCP+BBR、UDP NAT 会话表），并将 `hijack` DNS 流量直连 `DnsController`（支持 FakeIP）。
   - **转发层**：统一通过 `InboundRouter` 进入 `honk-core` 的路由、Sniffing、ProxyGroup 与 Relay。

### 2.3 Shadowsocks `v2ray-plugin`（参考 `sing-box` `transport/sip003/v2ray.go`）
不引入外部 `v2ray-plugin` 子进程，直接按 `sing-box` 方式纯内建实现：
- 解析 `plugin_opts`：`mode`（默认 `websocket`，可选 `quic`）、`tls`、`cert` / `certRaw`、`host`（默认 `cloudfront.com`）、`path`（默认 `/`）、`mux`（默认 `1`）。
- 直接组合 `honk-outbound` 现有 TLS（补齐自定义 CA `cert`/`certRaw`）+ WebSocket / QUIC 传输层；当 `mux > 0` 时外包一层 V2Ray Mux 连接复用封装（复用既有 `vless::cool` Mux.Cool 帧编解码能力）。

---

## 3. 分阶段实施路线图

### Phase 0：既有断点收口 & 入站底座升级
1. **入站路由与上下文**：`InboundMeta` 补充 `auth_user` / `inbound_type`；[routing.rs](crates/honk-config/src/routing.rs) 与 `honk-core` 路由引擎支持 `inbound(...)`、`inbound_type(...)`、`auth_user(...)`。
2. **服务端 TLS 统一底座**：抽象 `ServerTlsAcceptor`（多证书、ALPN、mTLS 客户端校验、ECH Server 解密，整合现有 [reality.rs](crates/honk-inbound/src/reality.rs)）；为 [inbound.rs](crates/honk-config/src/inbound.rs) 扩展 `transport`、`multiplex`、`tls` 嵌套配置。
3. **既有多处“半成品”接线**：
   - 接线 `global.tls_fragment` / `tls_fragment_length` / `tls_fragment_interval` 到 [tls.rs](crates/honk-outbound/src/tls.rs) 握手前 TCP 分片；
   - 在 [socks5.rs](crates/honk-outbound/src/proxy/socks5.rs) 与 `honk-inbound` `mixed` 补齐 SOCKS4 / SOCKS4a 线协议；
   - 补齐 DoH / DoH3 `GET` 请求方式与自定义 headers。

### Phase 1：FakeIP 引擎 + 统一 `tun` Inbound + 通用透明入站
1. 落地 FakeIP 引擎（地址池、并发去重、`honk.db` 持久化、Clash API `/cache/fakeip/flush` 真实接入、全入口反查还原、`fakeip_icmp`）。
2. 落地跨平台统一 `InboundType::Tun`（Windows 整合 `honk-wintun`、Linux `/dev/net/tun`、macOS `utun`、Android fd 注入）。
3. 补齐 `redirect`（`SO_ORIGINAL_DST`）、独立 `tproxy` 与 `direct` 入站，降低非 eBPF 6.12 环境的透明代理门槛。

### Phase 2：出站与入站传输层、安全层及子特性对齐
1. **入站传输层 & 混淆（`honk-inbound`）**：
   - `vless` / `trojan` / `ss` 入站接入 `ws`、`httpupgrade`、`grpc`、`http`、`xhttp` 与服务端 `h2mux`/`smux`/`yamux`（含 `brutal`）解复用。
   - `hysteria2` 入站接入 `salamander`（复用 [salamander.rs](crates/honk-outbound/src/proxy/hysteria2/salamander.rs)）、`gecko` 与 `masquerade`。
   - `shadowtls` v3 入站补齐 `handshake_for_server_name`、`strict_mode`、`wildcard_sni`。
   - `snell` 入站补齐 **v5** 与 **v6 QUIC proxy UDP**（复用 [quic_proxy.rs](crates/honk-outbound/src/proxy/snell/quic_proxy.rs)）。
2. **出站 HTTP/3 与传输对齐（`honk-outbound`）**：
   - NaiveProxy over QUIC (HTTP/3)、HTTP 出站 HTTP/3、V2Ray `http` 传输。
   - MASQUE 出站补齐 `http2_connect_mode`（`plain`/`extended`）、`capsule_include_context_id`、`address_mode`、`advertise_routes`。
3. **协议子特性 & TLS 细节**：
   - Shadowsocks：`aes-192-gcm`、`xchacha20-ietf-poly1305` 与纯内建 `v2ray-plugin`。
   - VMess / VLESS / TUIC / Hy2 / Mux：`packetaddr`、VMess `global_padding` / `authenticated_length`、TUIC `udp_over_stream`、Hy2 `bbr_profile` / `gecko`、Multiplex `brutal`。
   - TLS 客户端：`client_certificate` / `client_key`（mTLS）、`certificate` / `certificate_path`（自定义 CA）、`disable_sni`、`min_version` / `max_version`、`cipher_suites`、扩展 `utls_imitate`。

### Phase 3：补全现代协议 Inbound & 实用 DNS 传输
1. **新增 4 类现代代理 Inbound（`honk-inbound`）**：
   - `vmess`（AEAD `alterId=0`、多用户、XUDP / PacketAddr / UoT v2 + 全套传输层）
   - `anytls`（多用户、`padding_scheme`、`fallback` / `fallback_for_alpn`、UoT）
   - `tuic` v5（多用户、`native` / `quic` UDP、0-RTT、`heartbeat`）
   - `naive`（H2 / H3 多用户认证 + Variant 1 padding）
   - 增强 `ss` 入站支持 `managed`（对接 Phase 4 `ssmapi`）。
2. **DNS 传输补齐（`honk-core/src/dns/`）**：
   - `local`（系统解析器）、`resolved`（`systemd-resolved`）、`dhcp`（接口 DHCP DNS）、`mdns`、DNS `group`。

### Phase 4：生态服务（Service）与 Tailscale / eBPF 深化
1. **Tailscale 生态**：`Taildrop`、`TailSSH`、Peer Relay（`relay_server_port`）、`system_interface` TUN。
2. **Service 体系**：`derp`（Tailscale DERP 中继服务端）、`acme` / `cloudflare-origin-ca` 自动证书签发、`ssmapi`、`cloudflared` 入站、`resolved` D-Bus 服务。
3. **eBPF 入站策略对齐**：内核/控制面 `fakeip_icmp` 与细粒度 `uid` / `android_user` / `package` / `mac` / `cidr` 过滤校准。

### Phase 5：远期规划（独立 Feature Gate，按需立项）
- `ssh`（基于纯 Rust `russh`）
- `tor`（`arti-client` 或外部 Tor 守护进程控制）
- `ikev2-client` / `ikev2-server`
- `openconnect` / `openvpn-client` / `openvpn-server`
- `tailcat` / `bridge` / `usbip` / `ccm` / `ocm` / `hysteria-realm`

---

## 4. 工程保障

- **双向互通门禁**：利用 `sing-box` 作为标准测试对端，覆盖 `honk Outbound ↔ sing-box Inbound` 与 `honk Inbound ↔ sing-box Outbound`（TCP/UDP、FakeIP、XUDP/UoT/PacketAddr、REALITY/ECH/mTLS、Mux/Brutal）。
- **体积与平台门禁**：重依赖与平台特化模块保持 Cargo feature / target 隔离，守护 Linux static musl、Android NDK 与 Windows 产物构建。
- **配置与文档同步**：按 [config.rs](crates/honk-config/src/config.rs) 与 [share_link.rs](crates/honk-config/src/share_link.rs) 契约同步更新 `.dae` 解析、结构化 serde、`Node::derive_id` 与双语文档。
