# honk (`sing-box-alignment`) 对齐 sing-box 协议族规划

Status date: 2026-12-16
Baseline: `honk` `dev` (`v0.1.0-beta.19` 汇合目标) -> `sing-box-alignment` (`eb06d43e`, Phase 0–2 已完成) vs `sing-box` (`v1.15.0-beta.1` / `testing-ebpf`)

## 定位与已锁定架构决策

1. **综合性代理与网络内核**：基于 `honk-inbound`、`EndpointServer` 与 `honk-wintun`，统一支持出站（Outbound）、入站（Inbound）、双向 L3 Endpoint、透明代理与系统服务；模块分层全面参考 `sing-box` 实现模式。
2. **彻底切换为纯 JSON 配置（PR 0A 已落地，一刀切移除 `.dae`）**：
   - 以 `sing-box` 兼容 JSON 与 `honk` 规范 JSON 作为**唯一原生配置格式**（`inbounds` / `endpoints` / `outbounds` / `route` / `dns` / `experimental` / `services` / `certificate_providers`），保留 `honk` 独有核心能力（`ebpf`、`Score`、`xhttp`、`snell`、`masque` WARP 等）。
   - 已移除 `.dae` DSL 解析器、`tools/dae-parse/` 与 `.dae` 夹具，并将 [native_api/config.rs](crates/honk-core/src/service/api/config.rs)、`honk-tool` 与 `ci/` 烟雾/压测脚本全量迁移为 JSON。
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
- **双向 Endpoint（[honk-endpoint/src/lib.rs](crates/honk-endpoint/src/lib.rs)）**：`wireguard`（多 peer `gotatun` + `ShardedNetstack`）、`masque`（RFC 9484 `CONNECT-IP` HTTP/3 server）。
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
   - 参考 `sing-box` `store.go` 采用 **1024 步长预留（`reservedStep`）** 降低写盘频率；在 [state.rs](crates/honk-core/src/experimental/state.rs) `honk.db` 新增 `fakeip_meta` 与 `fakeip_entries` 表，受 `experimental.cache_file.store_fakeip` 控制，Range 变更自动重置，同时接通 Clash API `/cache/fakeip/flush`。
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

### Phase 2.5：性能底座汇合、模块化重构、统一 TUN/Netstack 与 Endpoint 统一配置（进行中，Phase 3 之前执行）
1. **双线汇合（已完成，`6e190b4e`..`dd8c1c46`）**：
   - 已将 `dev` 的 `v0.1.0-beta.19` 完整性能底座与独立 git fork（`atpd-project/honk-{mio,tokio,quinn}` + `weekly.yml` 上游漂移追踪 & 自动清理、Windows `ConnectEx` + 单线程 QUIC driver/relay + `CopyDir 512 KiB`、SS-2022/TLS13/Snell v6/`vless-plain` `splice(2)` 快路径）合入 `testing`。
   - 已在 `ci.yml` 补齐 `Android clippy gate (arm64 + eBPF)`、`Windows clippy & unit tests` 以及 `build.yml` musl 缓存优化。
2. **Crate 边界与正交分包（对标 `sing-box` 架构，已完成 6 个新 crate，剩余 `honk-dns` 协议层）**：
   - 命名最佳实践：Cargo crate 名保持短前缀 `honk-*`（避免 crates.io 撞名），主包内部模块不带前缀（`adapter` / `option` / `route` / `dns` / `transport` / `service` / `protocol` / `experimental` / `daemon`），对外发行二进制与仓库名在 Phase 2.5 收官后统一更名为 **`honk-box`** / **`honk-box.exe`**（`atpd-project/honk-box`）。
   - 控制面 API 正交归属（对齐 `sing-box`）：**`native_api`**（含 `doona` 内嵌 UI、配置修订、probe、DNS/geodata 管理）归为 **`service/api`** 作为一等 `honk_adapter::Service` 挂载（不放 `experimental/`、不与 datapath 混耦）；**`clash_api`**（Clash/Zashboard 兼容）、`state`（`honk.db`）、`mode` 归 **`experimental/`**；实例锁、热重载、日志/观测环归 **`daemon/`**。
   - 已拆出并接入三端 CI：`crates/honk-adapter`（对标 `sing-box/adapter/`，`StartStage` / `Service` / `ServiceManager`，`910412aa`）、`crates/honk-platform`（含 Windows `1ms` 定时器守卫）、`crates/honk-router`（纯跨平台规则/GeoSite/GeoIP/LPM 引擎）、`crates/honk-endpoint`（双向 `Endpoint` trait + 3 阶段 `EndpointManager`）、`crates/honk-netstack`（基于 `concord-netstack v0.1.0+3`，release `opt-level = 3`）、`crates/honk-tun`（基于 `concord-tun v0.1.0+3` + `vendor/tun-rs`，吸收 `reF1nd/sing-tun` 虚拟 DNS 本地回 ICMP Echo 与 ICMP 并发上限防泄漏，`7feb932a`）。
   - 已落地 `server-inbounds` 编译期拆离（`49dbff88`）：Windows 发布构建默认 `--no-default-features`，Android 构建已移除 `,server`。
   - 待跟进：`honk-dns` 纯协议/路由/FakeIP 层剥离（需先解耦 `stats`/`observe`/`state`）。
3. **统一 TUN 与 Netstack（`tun-rs` + `honk-netstack` + `honk-tun`，已完成双端切换 `9da1c856`）**：
   - 已基于 `concord` `upstream/main`（`62ba5f98`, `v0.1.0+3`）落盘 `crates/honk-netstack`、`crates/honk-tun` 与补丁版 `vendor/tun-rs`，按 `sing-box` `option/tun.go` 补齐 `TunInboundConfig` JSON schema 及负向/旧字段归一化测试（`7f7b78cb`, `80738e7b`）。
   - 已将 `crates/honk-inbound/src/tun.rs` 与 `crates/honk-wintun/src/tun.rs` 正式切换至 `honk-tun` + 共享 `RouterFlowSink`（净删 **-888 行**重复桥接代码），并彻底移除两处对旧 `wintun = "0.5"` 与 `honk-tailscale` 的依赖。
4. **Endpoint 统一配置与运行时抽象（Phase 1 & 2 已落地，待 Phase 3）**：
   - 已完成 `crates/honk-endpoint` 独立 crate、`Endpoint` 双向 trait（`WireGuardEndpoint` 共享 `ShardedNetstack` 双向收发）与 3 阶段 `EndpointManager`（复用 `honk_adapter::StartStage`）。
   - 待跟进：将 `EndpointManager` 接入 `honk-core` / `honk-wintun` 出站路由表，并把 `TailscaleEngine` 统一收口为 `TailscaleEndpoint`。
5. **性能微调与 Windows 压测重设计 Backlog（`beta.19` 后跟进，逐项状态）**：
   - **[已完成] 测试拓扑铁律（废除 Windows 服务端压测，统一单机客户端对比协议）**：已彻底废除旧版 Windows-as-server 压测；所有基准压测统一归口到 `.github/workflows/bench-server.yml`（`platform: linux | windows | both`）：Linux 跑 `honk↔honk` / `concord` / `sing-box` / `shoes` 全协议对比，Windows 跑 `Windows Client Compare`（纯客户端 `honk.exe --no-default-features` vs `sing-box.exe` vs `concord.exe`，默认共享 `sing-box.exe` 服务端，也支持可选 `server_host` 指向外部 Linux 服务端）。同时新增独立按需 workflow `.github/workflows/e2e.yml`（`E2E (Linux / TUN)` + `E2E (Windows / Wintun)` Matrix）实测双端真实 TUN 数据面。
   - **[已完成] Windows `1ms` 定时器粒度 & 全 TCP 入站 `TCP_NODELAY`**：已将 `timeBeginPeriod(1)`/`timeEndPeriod(1)` RAII 守卫上收进 `honk-platform` 并在 `honk-wintun` 入口启用，同时补齐 `direct`/`redirect`/`tproxy` 的 `set_nodelay(true)`（`71dc17c0`）。
   - **[已定位 / 确认保留] TLS 握手延迟（`+0.8 ~ +2.3 ms`）**：来自 BoringSSL 5.2 Chrome uTLS 后量子 `X25519MLKEM768` 协商，属预期安全特性、不影响持续吞吐。
   - **[已核实已有快路径] Linux `vless-plain` 客户端 `splice(2)`**：`honk-inbound/src/lib.rs` 已启用 `relay_vless_plain_then_fast` → `splice(2)`，`beta.19` 终版 Linux 压测 54/54 全胜。
   - **[已完成] Windows `ss-chacha20` 4S & `trojan-tls` 1S 复测反转（Run `49774767403`，同 EPYC 7763 + 共享 `sing-box` 服务端）**：`ss-chacha20` 4S 对 `sing-box` 由 `-14.9%` 反转为 `+15.7%`（1S `+71.2%`），`trojan-tls` 1S 对 `sing-box` `+51.7%`、对 `concord` 由 `-7.7%` 反转为 `+11.8%`；同 CPU 纵向对比 4S 7/8 提升、1S 6/8 提升。
   - **[下次发版前待查] Phase 2.5 基准对照遗留观察项（`49774767403` / `49771325160`）**：
     1. Windows `trojan-tls` p50 延迟较同 CPU 基线 `49721514350` 上涨 `+1.50 ms`（`4.99 → 6.49 ms`，而 `vless-tls-vision` 稳定在 `5.00 → 4.98 ms`），需排查握手/建连路径或 `sing-box 1.15` 服务端差异；
     2. Windows 3 个低开销协议客户端 CPU 耗时小幅上升：`vless-plain` `0.293 → 0.342 ms/MB`（`+16.7%`）、`snell-v6` `1.147 → 1.270`（`+10.7%`）、`ss-2022` `1.074 → 1.172`（`+9.1%`）；
     3. Linux `ss-2022-multi`（1S `-28.4pp` / 4S `-12.1pp`）与 `snell-v6`（1S `-60.5pp` / 4S `-15.5pp`）对 `sing-box` 相对领先收窄，下次同机复测确认是否为 `EPYC 9V74` vs `9V45` 差异或 `sing-box 1.15` 提速。
6. **验收门禁（无退化铁律）**：Linux / Windows / Android 全端 CI 全绿（含按需 `e2e.yml` 双端真实 TUN Matrix）；在每个阶段性可压测节点触发 `bench-server.yml`（`platform: both` 覆盖 Linux 与 Windows Client Compare）/ AWS 20G `stress-compare.yml` 对照 `v0.1.0-beta.19` 基线逐项核对吞吐、延迟与内存（如实披露全部落后项），确认无退化再推进 `honk-box` 统一更名与 Phase 3。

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
2. **Service 体系（`service/` 正交组织，统一实现 `honk_adapter::Service` + 顶层 `services[]` JSON + `services` feature 裁剪）**：
   - `service/api`（`native_api` + 内嵌 `doona` UI，从 `honk-core` 抽离为一等 `Service`）、`service/mcp`（迁入 `honk-mcp`，支持作为 `Service` 挂载及 `honk-box mcp` 子命令）、`service/derp`（Tailscale DERP 中继服务端）、`service/acme` & `service/origin_ca`（自动证书签发）、`service/ssmapi`、`service/resolved`（D-Bus 服务）、`service/oomkiller`（内存水位看门狗，联动 `honk_netstack::pressure::PressurePublisher`）、`cloudflared` 入站。
3. **eBPF 入站策略对齐**：细粒度 `uid` / `android_user` / `package` / `mac` / `cidr` 过滤校准。

### Phase 5：远期规划（`vpn-endpoints` 等独立 Feature Gate）
- `ssh`（基于纯 Rust `russh`）、`tor`（`arti-client` 或外部 Tor 守护进程控制）、`ikev2-client` / `ikev2-server`、`openconnect` / `openvpn-client` / `openvpn-server`、`tailcat` / `bridge` / `usbip` / `ccm` / `ocm` / `hysteria-realm`。

---

## 4. 工程保障

- **双向互通门禁**：利用 `sing-box`（及 Snell / Xray）作为标准测试对端，覆盖 `honk Outbound ↔ 对端 Inbound` 与 `honk Inbound ↔ 对端 Outbound`（TCP/UDP、`.srs`/`rule_action`、FakeIP、Snell v4–v6、XUDP/UoT/PacketAddr、REALITY/ECH/mTLS、Mux/Brutal）。
- **Feature Gate 与体积守卫**：`default`（客户端核心）与 `server-inbounds` / `services` / `ebpf` / `vpn-endpoints` 分层隔离，保障静态 musl、Android NDK 与 Windows 产物构建。
