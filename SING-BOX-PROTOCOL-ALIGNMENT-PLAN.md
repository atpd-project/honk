# honk (`sing-box-alignment`) 对齐 sing-box 协议族规划

Status date: 2026-12-16
Baseline: `honk` `dev` (`v0.1.0-beta.19` 汇合目标) -> `sing-box-alignment` (`eb06d43e`, Phase 0–2 已完成) vs `sing-box` (`v1.15.0-beta.1` / `testing-ebpf`)

## 定位与已锁定架构决策

1. **综合性代理与网络内核**：基于 `honk-inbound`、`EndpointServer` 与 `honk-wintun`，统一支持出站（Outbound）、入站（Inbound）、双向 L3 Endpoint、透明代理与系统服务；模块分层全面参考 `sing-box` 实现模式。
2. **彻底切换为纯 JSON 配置（PR 0A 已落地，一刀切移除 `.dae`）**：
   - 以 `sing-box` 兼容 JSON 与 `honk` 规范 JSON 作为**唯一原生配置格式**（`inbounds` / `endpoints` / `outbounds` / `route` / `dns` / `experimental` / `services` / `certificate_providers`），保留 `honk` 独有核心能力（`ebpf`、`Score`、`xhttp`、`snell`、`masque` WARP 等）。
   - 已移除 `.dae` DSL 解析器、`tools/dae-parse/` 与 `.dae` 夹具，并将 [native_api/config.rs](crates/honk-core/src/native_api/config.rs)、`honk-tool` 与 `ci/` 烟雾/压测脚本全量迁移为 JSON。
3. **保留 `Snell` 为主力协议，剔除过时淘汰与冷门非标协议（Won't-Do / Removed）**：
   - **主力协议重点保留**：完整保留并持续强化 `snell` v3–v6 出站、`quic_proxy`、Clash/sing-box 导入以及 v4/v6 入站（Phase 2 补齐 v5 与 v6 `quic_proxy` 入站）。
   - **已从代码与规划中移除/不做**：`juicity`、`sudoku_mask`、`shadowsocksr`、Shadowsocks 遗留流加密（`rc4-md5`、`aes-*-cfb`、`aes-*-ctr`、`chacha20-ietf`、`xchacha20`）、VMess 非 AEAD（`alterId > 0`）、`hysteria` v1、`shadowtls` v1/v2、`snell` v1/v2；配置导入遇到时直接报错拒绝。
4. **重型 VPN 与外部生态协议放入远期（Phase 5）**：`ikev2`、`openconnect`、`openvpn`、`tor`、`ssh`、`tailcat`、`bridge`、`usbip`、`ccm`/`ocm`/`hysteria-realm` 独立 feature 隔离，远期按需实现。
5. **Phase 1 一步到位全对齐路由与 FakeIP**：
   - 完整实现 `sing-box` `rule_set`（本地/远程 `.srs` 二进制与 `.json`）及 `rule_action` 管线（`sniff`、`resolve`、`hijack-dns`、`route-options`、`reject`）。
   - **eBPF 全量下推 + ABI 扩展**：扩展 [routing_policy.rs](crates/honk-ebpf-common/src/routing_policy.rs) 的 `RoutingDecision` 动作码（`Route` / `RejectDrop` / `RejectReply` / `HijackDns` / `NeedSniff` / `NeedResolve` / `RouteOptionsId`），按需扩容 `ROUTING_FACT_CAPACITY`（512/1024）以承接 `.srs` 编译；静态可决动作纯内核执行，载荷/DNS 动作携精确 `action_id` 送 `dae0` 用户态管线。
   - **FakeIP 引擎**：参考 `sing-box` `dns/transport/fakeip/store.go` 实现持久化与全数据面反查还原（含 `fakeip_icmp`）。
6. **统一单内核运行时**：将 [honk-wintun](crates/honk-wintun/src/lib.rs) 收编为跨平台统一 `InboundType::Tun` 的 Windows 驱动后端，移除重复的 `StandaloneRuleEngine`；Linux / Windows / macOS / Android 全部共用 `honk-core` 同一套路由、FakeIP DNS、`Score` 反馈与 `connection_tracker` / Clash+Native API 观测。
7. **Cargo Feature 细粒度门控（类 `sing-box` build tags）**：`default` 保持客户端核心（outbound + fakeip + rule_set + tun + mixed/socks/http）；`server-inbounds`、`services`、`ebpf`、`vpn-endpoints` 独立开关控制，`full` 全量开启。

---

## 1. 当前状态与真实缺口

### 1.1 已有基础
- **出站（`honk-outbound`）**：`direct`、`block`、`socks5`、`http` (H1/H2)、`shadowsocks` (AEAD + SS2022 + `simple-obfs` + `shadow-tls` v3)、`trojan`、`vmess` (AEAD + UoT v2/XUDP)、`vless` (Vision + Encryption + Mux.Cool + H2 + XUDP/UoT)、`hysteria2`、`tuic` (v5)、`anytls`、**`snell` (v3–v6 + QUIC proxy)**、`naive` (H2)、`shadowtls` (v3)、`wireguard`、`masque` (RFC 9484 CONNECT-IP + Cloudflare WARP [warp_tls.rs](crates/honk-outbound/src/proxy/masque/warp_tls.rs))、`tailscale`、`chain`。
- **入站（[honk-inbound/src/lib.rs](crates/honk-inbound/src/lib.rs)）**：`mixed`（单端口 SOCKS5 + HTTP）、`ss`（AEAD + SS2022 TCP/UDP 多用户）、`hysteria2`（QUIC/H3 多用户）、`vless`（TCP/UDP + TLS + [REALITY Server](crates/honk-inbound/src/reality.rs) + Vision + XUDP `CMD_MUX 0x03`）、`trojan`（TLS TCP/UDP）、**`snell`（v4 & v6 TCP）**、`shadowtls`（v3）、Linux `splice(2)` 零拷贝泵。
- **双向 Endpoint（[honk-inbound/src/endpoint.rs](crates/honk-inbound/src/endpoint.rs)）**：`wireguard`（多 peer `gotatun` + `ShardedNetstack`）、`masque`（RFC 9484 `CONNECT-IP` HTTP/3 server）。
- **Windows TUN（[honk-wintun/src/lib.rs](crates/honk-wintun/src/lib.rs)）**：`wintun.dll` L3 TUN 桥接 `ShardedNetstack` + `InboundRouter`。

### 1.2 相对于 `sing-box` 的真实缺口
- **配置与路由架构**：[inbound.rs](crates/honk-core/src/inbound.rs) 尚未接入 `connection_tracker`/`stats`/Sniffing/`Score`；缺 `sing-box` `.srs` `rule_set` 与 `rule_action`；缺统一 `Dialer` trait（per-outbound `detour`/`bind_interface`/`routing_mark`/`domain_resolver`）。
- **入站传输层与功能盲区**：[honk-config/src/inbound.rs](crates/honk-config/src/inbound.rs) 缺少通用 `transport` / `multiplex` / `tls` 嵌套字段；`vless`/`trojan`/`ss` 入站仅支持裸 TCP/TLS/REALITY，缺 `ws`/`grpc`/`httpupgrade`/`http`/`xhttp` 与服务端 Multiplex 解复用；`hysteria2` 入站缺 `salamander`/`gecko`/`masquerade`；`shadowtls` 入站缺多 SNI `handshake_for_server_name`/`strict_mode`/`wildcard_sni`；**`snell` 入站缺 v5 与 v6 QUIC proxy UDP**；`mixed` 缺 SOCKS4/4a 与独立 `socks`/`http` 区分。
- **缺失的现代入站类型**：`vmess`、`tuic` (v5)、`anytls`、`naive` (H2/H3)、跨平台统一 **`tun`**、`redirect`、独立 `tproxy`、`direct`。
- **出站与安全子特性**：`global.tls_fragment` 只解析未接线；`socks4://`/`socks4a://` 只解析未拨号；NaiveProxy/HTTP 出站缺 HTTP/3；缺 V2Ray `http` 传输、Multiplex `brutal`、VMess/VLESS `packetaddr`、VMess `global_padding`/`authenticated_length`、TUIC `udp_over_stream`、MASQUE `plain` H2/`address_mode`/`advertise_routes`、TLS mTLS/自定义 CA/`disable_sni`/min-max version/`cipher_suites`/多浏览器 uTLS、SS `aes-192-gcm`/`xchacha20-ietf-poly1305` 与内建 `v2ray-plugin`、Hy2 `gecko`/`bbr_profile`。
- **DNS 缺口**：缺 `fakeip`、`local`、`resolved`、`dhcp`、`mdns`、`group`、DoH `GET` 与自定义 headers。

---

## 2. 关键技术设计模式（参考 `sing-box`）

### 2.1 纯 JSON 配置体系与 `native_api` 改造（已落地）
- `honk-config` 对齐 `sing-box` 兼容 JSON 与 `honk` 规范 JSON，同时移除 `.dae` DSL 与夹具；`native_api/config.rs` 切换为基于 JSON Schema 校验 + 结构化 JSON 段编辑 + `.json` revision 持久化（`honk.db`）。

### 2.2 统一 `Dialer`、`RoutePipeline` 与 `InboundRouter`
- **统一 `Dialer` trait**（参考 `sing-box` `common/dialer`）：下沉 `detour`、`bind_interface`、`inet4/6_bind_address`、`routing_mark`、`domain_resolver`、`tcp_fast_open`、`mptcp`、`udp_fragment` 到公共拨号层；`sing-box` `detour` 通过 `DetourDialer` 递归拨号并与既有 `chain` / 组 `exit` 共用 `tunneled_dial` 机制。
- **统一入站与观测接入**：[honk-core/src/inbound.rs](crates/honk-core/src/inbound.rs) 补充 `InboundMeta.auth_user` / `inbound_type` / `source_mac` / `process_info`，连接生命周期全量接入 `connection_tracker`、`stats`、Sniffing 与 `Score` 归因。
- **服务端通用分层**（参考 `sing-box` `listener` + `common/tls` + `transport/v2ray` + `common/mux`）：抽离统一 `Listener`（`ListenOptions` / `ProxyProtocol`）、`ServerTlsAcceptor`（多证书 / ALPN / mTLS / ECH Server / 整合 [reality.rs](crates/honk-inbound/src/reality.rs)）、`V2RayServerTransport` 与 `InboundMultiplex`。

### 2.3 `DnsRouter` 与 FakeIP 持久化（参考 `sing-box` `dns/router.go` & `dns/transport/fakeip`）
1. **统一 `DnsRouter` IR**：支持 `action`（`route` / `route-options` / `reject` / `predefined` / `fakeip`）与 `response` 阶段重评估，由 `route.rules` 的 `hijack-dns` 动作触发接入。
2. **FakeIP 地址池与持久化**：
   - IPv4（默认 `198.18.0.0/15`）与 IPv6（默认 `2001:2::/48`）双池，跳过网络/广播地址，池满回绕清理旧反向映射；并发分配使用 `inflight` singleflight 去重。
   - 参考 `sing-box` `store.go` 采用 **1024 步长预留（`reservedStep`）** 降低写盘频率；在 [state.rs](crates/honk-core/src/state.rs) `honk.db` 新增 `fakeip_meta` 与 `fakeip_entries` 表，受 `experimental.cache_file.store_fakeip` 控制，Range 变更自动重置，同时接通 Clash API `/cache/fakeip/flush`。
   - 多入口（`honk-inbound` / `tun` / eBPF / TProxy）路由前反查 FakeIP 注入真实域名，eBPF TC 与 `tun` 支持 `fakeip_icmp` 本地代答。

### 2.4 统一 `tun` Inbound（参考 `sing-box` `option/tun.go` + `protocol/tun`）
- 收编 [honk-wintun](crates/honk-wintun/src/lib.rs) 进 `honk-core` 统一单内核，移除 `StandaloneRuleEngine` 与独立入口二分格局。
- `InboundType::Tun` 统一配置（`interface_name`、`mtu`、`address`、`auto_route`、`strict_route`、`route_address`/`route_exclude_address`、`dns_mode`、`include/exclude_{uid,package,interface}`、`netns`），平台驱动（Windows `wintun.dll`、Linux `/dev/net/tun`、macOS `utun`、Android `VpnService` fd）统一接入 `ShardedNetstack` + `InboundRouter`。

### 2.5 Shadowsocks `v2ray-plugin`（参考 `sing-box` `transport/sip003/v2ray.go`）
- 无外部二进制子进程，纯内建解析 `plugin_opts`（`mode=websocket|quic`、`tls`、`cert`/`certRaw`、`host`、`path`、`mux`），直接复用 `honk-outbound` 现有 TLS + WS/QUIC 传输层与 `vless::cool` Mux.Cool 帧封装。

---

## 3. 分阶段实施路线图

### Phase 0：纯 JSON 切轨、轻量裁剪 & 内核公共底座（已完成）
1. **已完成（PR 0A + `Juicity`/`SudokuMask` 移除）**：配置全面切换 JSON；移除无活跃生态的 `juicity` 与 `sudoku_mask`，并完整保留 `Snell` 主力协议。
2. **统一 `Dialer` & 入站观测底座**：实现公共 `Dialer` trait（支持 `detour`）；[honk-core/src/inbound.rs](crates/honk-core/src/inbound.rs) 补齐 `auth_user` 与 `connection_tracker` / `stats` / `Score` 接入；建立 `ServerTlsAcceptor` 与 `Listener` 抽象。
3. **既有“半成品”接线**：
   - 接线 `tls_fragment` 到 [tls.rs](crates/honk-outbound/src/tls.rs) 握手前 TCP 分片；
   - 在 [socks5.rs](crates/honk-outbound/src/proxy/socks5.rs) 与 `honk-inbound` `mixed` 补齐 SOCKS4 / SOCKS4a 线协议；
   - 补齐 DoH / DoH3 `GET` 请求与自定义 headers。

### Phase 1：`rule_set` + `rule_action` + eBPF ABI + FakeIP + 统一 `tun`（已完成）
1. **完整 `rule_set` & `rule_action`**：实现 `.srs` 二进制解码、`.json` 规则集、远程下载/缓存更新，以及 `sniff`、`resolve`、`hijack-dns`、`route-options`、`reject` 动作管线。
2. **eBPF 下推与 ABI 升级**：扩展 [routing_policy.rs](crates/honk-ebpf-common/src/routing_policy.rs) `RoutingDecision` 动作码与 `ROUTING_FACT_CAPACITY`（512/1024），完善 [routing.rs](crates/honk-core/src/ebpf/real/routing.rs) 编译 `.srs` IP/域名位图及 `action_id` 回送 `dae0` 接管。
3. **统一 `DnsRouter` 与 FakeIP 闭环**：落地 `DnsRouter` IR、`fakeip` 地址池 + `honk.db` 持久化 + Clash API `/cache/fakeip/flush` + 全入口反查与 `fakeip_icmp`。
4. **跨平台统一 `tun` & 透明入站**：收编 `honk-wintun` 到 `honk-core`，落地 Linux/macOS/Android `tun` 与 `redirect` / 独立 `tproxy` / `direct` 入站。

### Phase 2：出站与入站传输层、安全层及子特性对齐（已完成，`eb06d43e`）
1. **入站传输层 & 混淆（`honk-inbound`，`server-inbounds` feature）**：
   - `vless` / `trojan` / `ss` 入站接入 `ws`、`httpupgrade`、`grpc`、`http`、`xhttp` 与服务端 `h2mux`/`smux`/`yamux`（含 `brutal`）解复用。
   - `hysteria2` 入站接入 `salamander`（复用 [salamander.rs](crates/honk-outbound/src/proxy/hysteria2/salamander.rs)）、`gecko` 与 `masquerade`。
   - `shadowtls` v3 入站补齐 `handshake_for_server_name`、`strict_mode`、`wildcard_sni`。
   - **`snell` 入站补齐 v5 与 v6 QUIC proxy UDP**（复用 [quic_proxy.rs](crates/honk-outbound/src/proxy/snell/quic_proxy.rs)）。
2. **出站 HTTP/3 与传输对齐（`honk-outbound`）**：
   - NaiveProxy over QUIC (HTTP/3)、HTTP 出站 HTTP/3、V2Ray `http` 传输。
   - MASQUE 出站补齐 `http2_connect_mode`（`plain`/`extended`）、`capsule_include_context_id`、`address_mode`、`advertise_routes`。
3. **协议子特性 & TLS 细节**：
   - Shadowsocks：`aes-192-gcm`、`xchacha20-ietf-poly1305` 与纯内建 `v2ray-plugin`。
   - VMess / VLESS / TUIC / Hy2 / Mux：`packetaddr`、VMess `global_padding`/`authenticated_length`、TUIC `udp_over_stream`、Hy2 `bbr_profile`/`gecko`、Multiplex `brutal`。
   - TLS 客户端：`client_certificate`/`client_key`（mTLS）、`certificate`/`certificate_path`（自定义 CA）、`disable_sni`、`min_version`/`max_version`、`cipher_suites`、多浏览器 `utls_imitate`。

### Phase 2.5：性能底座汇合、模块化重构、统一 TUN/Netstack 与 Endpoint 统一配置（下一步，Phase 3 之前执行）
1. **双线汇合（合入 `dev` `v0.1.0-beta.19`）**：
   - 将 `dev` 的 `v0.1.0-beta.19` 完整性能底座与干净依赖合并进 `sing-box-alignment`：独立 git fork（`atpd-project/honk-{mio,tokio,quinn}` + `weekly.yml` 上游漂移追踪）、Windows `ConnectEx` + 单线程 QUIC driver/relay + `CopyDir 512 KiB`、SS-2022/TLS13/Snell v6/`vless-plain` `splice(2)` 快路径。
   - 门禁：`ci.yml`、`android.yml` 与 `bench-server.yml` 全端零回归、零编译警告。
2. **Crate 边界与 Feature-Gate 拆分（对标 `concord` 模块化分层）**：
   - 从 `honk-core` 拆出 `honk-platform`（socket/route/ConnectEx/UDP batch/OS 差异隔离）、`honk-dns`（独立 DNS 引擎）、`honk-router`（规则/SRS/FakeIP）；
   - 正式落地 `default`（客户端核心）与 `server-inbounds` / `services` / `ebpf` / `vpn-endpoints` 隔离，守住 Windows/Android 客户端体积（`< 16 MiB`）：
     - `honk-inbound` 按「客户端必备本地入口（`mixed`/`http`/`socks5` + TUN）」与「代理协议服务端（`server-inbounds`：`ss`/`ss-2022`/`vless`/`trojan`/`hysteria2`/`snell` 等）」编译期拆离；Windows / Android 客户端发布包默认关闭 `server-inbounds`，Linux 服务端/软路由默认开启（单机 Windows loopback E2E 按需加 `--features server-inbounds` 或由外部 Linux 服务端替代）。
3. **统一 TUN 与 Netstack（`tun-rs` + `concord-netstack`）**：
   - 吸收 [honk-wintun](crates/honk-wintun/src/lib.rs) 到统一多平台 TUN 层（`tun-rs` 覆盖 Windows/macOS/Linux/Android）；
   - 接入 `concord-netstack` 承载桌面与移动端用户态 TCP/IP 栈，与 Linux 软路由 eBPF（130 Gbps）形成双引擎互补。
4. **Endpoint 统一配置与运行时抽象**：
   - 对齐 `sing-box` 顶层 `endpoints[]` 契约（统一双向端点生命周期、路由挂载与出站/入站复用）；
   - 将 `wireguard`、`honk-tailscale`、`masque`/WARP 统一收口到 `Endpoint` trait 与纯 JSON `endpoints[]` 配置块，为 Phase 4（Tailscale 深化）与 Phase 5（`vpn-endpoints`）提供即插即用底座。
5. **性能微调与 Windows 压测重设计 Backlog（`beta.19` 后跟进）**：
   - **测试拓扑铁律（废除 Windows 服务端压测）**：凡是以 Windows 作为代理服务端的基准测试均需重设计，统一改为 **`Windows Client → Linux Server`** 真实生产拓扑（Linux 跑 `honk-core` / `sing-box` 服务端，Windows 跑 `honk.exe` / `sing-box.exe` / `concord.exe` 客户端及 `honk-wintun` / `tun-rs` TUN 路径），彻底消除 Windows 服务端与同机 4 核争抢失真。
   - **Windows `trojan-tls` 1-Stream（`-34.9%` vs `concord` on EPYC / `-22.7%` on Xeon）**：排查单流非 Vision TLS 路径（BoringSSL + 用户态 copy）与 `concord`（rustls/aws-lc-rs）的差距。
   - **Windows/Linux TLS 握手延迟（`+0.8 ~ +2.3 ms` vs `sing-box`/`concord`）**：排查 BoringSSL 新建连接握手开销（证书解析/cipher 协商/TLS session 复用）。
   - **Linux `vless-plain` 客户端侧 `splice(2)`（1S `-12.6%` vs `sing-box`）**：客户端发完 VLESS 请求首包头后切入内核 `splice(2)`，与服务端 `reply_prefix` 对齐。
   - **Windows `ss-chacha20` 4-Stream（`-14.9%` vs `concord` on Intel Xeon 8573C）**：评估将 ChaCha20-Poly1305 AEAD 切至 BoringSSL `EVP_AEAD_chacha20_poly1305`（利用 AVX-512 汇编加速）。
   - **Windows 延迟偶发 `5–15 ms` 毛刺**：排查 Windows 默认 `15.625 ms` 时钟粒度（`timeBeginPeriod(1)` / TCP delayed-ACK）影响。
6. **验收门禁**：Linux / Windows / Android 全端 CI + `bench-server.yml` + AWS 20G `stress-compare.yml` 回归归档至 `bench`。

### Phase 3：补全现代协议 Inbound & 实用 DNS 传输
1. **新增现代代理 Inbound（`server-inbounds` feature）**：
   - `vmess`（AEAD `alterId=0`、多用户、XUDP / PacketAddr / UoT v2 + 全套传输层）
   - `anytls`（多用户、`padding_scheme`、`fallback` / `fallback_for_alpn`、UoT）
   - `tuic` v5（多用户、`native` / `quic` UDP、0-RTT、`heartbeat`）
   - `naive`（H2 / H3 多用户认证 + Variant 1 padding）
   - 增强 `ss` 入站支持 `managed`（对接 `ssmapi`）。
2. **DNS 传输补齐（`honk-core/src/dns/`）**：
   - `local`（系统解析器）、`resolved`（`systemd-resolved`）、`dhcp`（接口 DHCP DNS）、`mdns`、DNS `group`。

### Phase 4：生态服务（Service）与 Tailscale / eBPF 深化
1. **Tailscale 增强（`honk-tailscale`）**：`Taildrop`、`TailSSH`、Peer Relay（`relay_server_port`）、`system_interface` TUN。
2. **Service 体系（`services` feature）**：`derp`（Tailscale DERP 中继服务端）、`acme` / `cloudflare-origin-ca` 证书签发、`ssmapi`、`cloudflared` 入站、`resolved` D-Bus 服务。
3. **eBPF 入站策略对齐**：细粒度 `uid` / `android_user` / `package` / `mac` / `cidr` 过滤校准。

### Phase 5：远期规划（`vpn-endpoints` 等独立 Feature Gate）
- `ssh`（基于纯 Rust `russh`）、`tor`（`arti-client` 或外部 Tor 守护进程控制）、`ikev2-client` / `ikev2-server`、`openconnect` / `openvpn-client` / `openvpn-server`、`tailcat` / `bridge` / `usbip` / `ccm` / `ocm` / `hysteria-realm`。

---

## 4. 工程保障

- **双向互通门禁**：利用 `sing-box`（及 Snell / Xray）作为标准测试对端，覆盖 `honk Outbound ↔ 对端 Inbound` 与 `honk Inbound ↔ 对端 Outbound`（TCP/UDP、`.srs`/`rule_action`、FakeIP、Snell v4–v6、XUDP/UoT/PacketAddr、REALITY/ECH/mTLS、Mux/Brutal）。
- **Feature Gate 与体积守卫**：`default`（客户端核心）与 `server-inbounds` / `services` / `ebpf` / `vpn-endpoints` 分层隔离，保障静态 musl、Android NDK 与 Windows 产物构建。
