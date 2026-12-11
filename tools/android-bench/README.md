# Android arm64：`honk` vs `sing-box`（纯 eBPF）+ `shoes` 真机同机复测包

<!-- ANDROID_BENCH_LATEST_CHART_START -->
![Latest Android real-device benchmark (tb324zc-sm8850-20261211-opt)](../../runs/tb324zc-sm8850-20261211-opt/chart.png)
<!-- ANDROID_BENCH_LATEST_CHART_END -->

![SS AEAD 4-stream read-batch A/B (tb324zc-sm8850-20261211-ss-opt)](../../runs/tb324zc-sm8850-20261211-ss-opt/chart.png)

本工具包用于在同一台已 Root 的 Android arm64 设备（如 Y700 / TB324ZC、PKX110 等）上，通过纯 `unshare -n` 隔离网络命名空间 + `veth` + 固定绑核（零 `unshare -m`、零 `mount`/`umount`），对 **`honk-core` (eBPF)** 与 **`sing-box` (eBPF `socket_assign`)** 连接同一 **`shoes` 服务端** 进行公平同机压测。

> 已彻底移除旧版 `tun` / `tproxy` / `redirect` / `cgroup-guard`（不再触碰 `netd` cgroup 挂载或 `iptables` 规则）。

## 拓扑与绑核（全同机隔离、零 Wi-Fi 抖动）

- **外层隔离 netns（`cmpwan`: `198.18.254.1/24`, `2001:db8:feed::1/64`）**：
  - 代理客户端（`honk-core` 或 `sing-box` eBPF）：绑核 **CPU 2/3**（`taskset 0c`）
  - 探针客户端（`measure` / `measure2`）：绑核 **CPU 4**（`taskset 10`）
- **Peer 隔离 netns（`cmppeer`: `198.18.254.2/24`, `2001:db8:feed::2/64`）**：
  - 探针服务端（`measure serve 4/6`）：绑核 **CPU 5**（`taskset 20`）
  - `shoes` 上游服务端（静态 `aarch64-unknown-linux-musl`）：绑核 **CPU 6**（`taskset 40`），同时承载 VLESS+TLS (`14431`)、Shadowsocks AEAD (`14432`)、Snell v6 (`14433`)，全开 TCP + UDP。
  - 经代理出 `shoes` 的目标流量通过内核 `table local` 源地址路由标记为 `.5` / `::5`，原生旁路保持 `.1` / `::1`，与探针 `gates` 路径见证 100% 兼容。

## 模式与测试组

- **7 种模式**（每轮自动轮转顺序均衡热衰减）：
  - `base`（原生内核直连基线）
  - `honk_vless_tls` / `honk_ss_aead` / `honk_snell_v6`
  - `sb_vless_tls` / `sb_ss_aead` / `sb_snell_v6`（仅 `ebpf` `socket_assign` inbound）
- **2 大测试组**：
  - `main`：TCP/UDP 首包与复用延迟 P50/P95/P99、TCP 单流上传/下载 & 4 流双向（256 MiB）、直连旁路、DNS 53、PSS 内存、CPU、UDP 负载下回显
  - `udp`：独立上行/下行 `64B×1k PPS`、`1200B×10k PPS`、`1200B×40k PPS` 丢包率 + 独立 DNS 来源核验

## 快速开始

```sh
# 1. 校验包内文件完整性
python3 bench.py verify

# 2. 只读检查手机环境（测试前请先停掉日常运行的 honk-core / sing-box）
python3 bench.py doctor

# 3. 一键下载 honk-core (v0.1.0-beta.14 arm64) 与 shoes (v0.4.8 静态 arm64)
python3 bench.py fetch-binaries --out inputs
# 若同时跑 sb_*，请把支持 with_ebpf 的 Android arm64 sing-box 放到 inputs/sing-box

# 4. 冒烟验证（双核心全模式各 1 轮短负载）
python3 bench.py smoke --honk inputs/honk-core --singbox inputs/sing-box --shoes inputs/shoes --out runs/smoke

# 5. 只测 honk + shoes（无需提供 --singbox）
python3 bench.py full --suite all --modes base,honk_vless_tls,honk_ss_aead,honk_snell_v6 --honk inputs/honk-core --shoes inputs/shoes --out runs/honk-only

# 6. 完整 8 轮 honk vs sing-box 同场正式压测（sing-box 1.15.0-alpha.17 走 shoes SS AEAD tcp_bulk 会 EOF，可按需排除 sb_ss_aead）
python3 bench.py full --suite all --modes base,honk_vless_tls,honk_ss_aead,honk_snell_v6,sb_vless_tls,sb_snell_v6 --honk inputs/honk-core --singbox inputs/sing-box --shoes inputs/shoes --out runs/full-vs

# 7. 生成 6 宫格中位数 + IQR 对比图，并自动把最新一张图更新到 bench README 与本 README
python3 plot_chart.py ../../runs/<run-id>/measurements.json ../../runs/<run-id>/chart.png --update-readme
```

> 从 WSL 调用 Windows ADB 时加 `--adb /mnt/c/Users/EricZhang/Downloads/platform-tools/adb.exe`；多设备连接时加 `--serial <device_serial>`。
