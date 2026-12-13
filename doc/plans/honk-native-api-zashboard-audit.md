# `honk` Native API × `zashboard` 适配全面审查与流畅度复核计划

> **目标**：系统性定位并消除 `zashboard` 接入 `honk` Native API 时「体感不流畅、切页/切节点迟滞、数据刷新拖沓」的根因，在保持协议契约清晰的前提下，使交互流畅度追平甚至超过 `sing-box` Clash API。

---

## 审查范围（精确落点）

| 维度 | `zashboard` 前端文件 (`/home/ezhang/work/zashboard`) | `honk` 后端文件 (`/home/ezhang/work/honk/crates/honk-core/src/native_api`) |
|---|---|---|
| 传输与事件流 | `src/assembly/*/honk*.ts`, `src/store/*` | `server.rs`, `handlers.rs`, `events.rs`, `events/http.rs`, `security.rs` |
| 首页 Overview | `src/assembly/overview/honk.ts` | `telemetry.rs`, `telemetry/`, `connections.rs`, `events.rs` |
| 节点与测速 Proxies | `src/assembly/proxies/honk.ts`, `honkCatalog.ts` | `groups.rs`, `catalog.rs`, `probes.rs`, `operations.rs` |
| 连接 Connections | `src/assembly/connections/honk.ts` | `connections.rs`, `flows.rs`, `pages.rs` |
| 日志 / 规则 / 配置 | `src/assembly/{logs,rules,config}/honk.ts` | `logs.rs`, `routing.rs`, `settings.rs`, `config.rs`, `management.rs` |

---

## 分阶段审查与修复路线

### Phase 1：传输层与连接复用体检（最高嫌疑）
> [!IMPORTANT]
> `honk` Native API 基于 **Hyper HTTP/1.1**，浏览器对同一 `host:port` 的 HTTP/1.1 并发连接上限通常只有 **6 条**。如果页面同时挂了多条长连接 SSE（例如 telemetry + logs + connections + events）或存在慢接口占用连接，普通点击（切节点、测速、切模式）会被浏览器硬生生排队阻塞！

- **排查项**：
  1. 统计 `zashboard` 在首页、Proxies、Connections、Logs 四个页面同时打开的 `EventSource` / 长连接 / 定时器数量；
  2. 核查 `honk` `native_api/server.rs` 的连接并发上限、keep-alive、以及读写锁/SQLite 同步阻塞是否卡住 HTTP handler；
  3. 核查认证/CORS 预检（`OPTIONS` preflight）是否导致每次 `POST`/`PATCH` 多一次往返（尤其是在 Tailscale 跨机访问时）。

### Phase 2：Proxies 页交互与 N+1 请求风暴审查
- **排查项**：
  1. **加载与刷新**：进 Proxies 页或切换节点后，`honk.ts` / `honkCatalog.ts` 是单次汇总拉取，还是对每个策略组逐一 `GET /api/v1/groups/{id}` 触发 **N+1 请求风暴**？
  2. **切节点体感**：点击切换节点后，前端是否先做乐观更新，还是必须等全量列表重拉完才变 UI？后端 `select_group_node` 响应耗时多少毫秒？
  3. **测速流程**：点击单节点/整组测速时，`operations` 轮询间隔、并发度、以及结果回填是否触发了不必要的全量 Catalog 重拉？
  4. **后端补齐评估**：如果 `honk` 缺一个一次返回「全部组 + 成员 + 最新健康延迟」的轻量汇总接口（或现有 `/api/v1/groups` 缺字段），评估后端补字段一次性消灭 N+1。

### Phase 3：Overview 首页流畅度审查
- **排查项**：
  1. 速度图、内存、活跃连接、累计流量的数据源是统一走一条事件流，还是各自起轮询/多条 SSE？
  2. 首页 4 个网站延迟测试（Baidu/Cloudflare/GitHub/YouTube）的触发时机、并发度与缓存/超时期望行为复核；
  3. 切回首页时是否重复初始化或触发大量冷请求。

### Phase 4：Connections 连接页实时性与大列表审查
- **排查项**：
  1. 核查 `assembly/connections/honk.ts` 是定时全量拉 `/api/v1/connections` 还是走事件流，刷新间隔和 Payload 体积多大；
  2. 核查关闭单条/全部连接后的 UI 反馈速度；
  3. 核查高频全量替换数组是否引发 Vue 响应式重渲染掉帧。

### Phase 5：Logs / Rules / Config 体验与一致性审查
- **排查项**：
  1. `Logs`：SSE 断线重连、后台切页是否泄漏连接（白白占掉 6 个 HTTP/1.1 槽位之一）；
  2. `Rules`：规则列表分页/缓存，是否每次切到 Rules 页都全量重拉大 JSON；
  3. `Config`：切模式（Rule/Global/Direct）、改设置、重载配置时的响应延迟与状态同步。

### Phase 6：实测量化验收（Pixel `:9080` / Y700 `:9527`）
- 修复前后对同一台设备采集客观指标对比：
  - **并发长连接数**（目标：任意页面 ≤ 1–2 条 SSE，绝不占满 6 槽位）；
  - **切页首屏请求数 & 总耗时**（消灭 N+1）；
  - **切节点 / 切模式 / 测速响应 P50/P95 延迟**；
  - 逐项确认无功能回退后，分别提交到 `atpd-project/honk` 和 `ruaue/zashboard`。

---

## 确认后立即开干

1. **改动边界**：本次审查出的问题，**允许同时修改 `honk` 后端和 `zashboard` 前端**，还是优先只改 `zashboard`？
2. **体感痛点排序**：你平时用起来觉得最卡/最不跟手的是哪几个动作？（例如：进 Proxies 慢、切节点慢、进 Connections 卡、首页刷新慢、还是切页卡顿？）
