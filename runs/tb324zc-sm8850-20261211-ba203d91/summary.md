# honk vs sing-box Real-Device Benchmark (Full 7 Modes, SS Read-Batch Opt) — TB324ZC (SM8850)

![TB324ZC (SM8850) 8-round 7-mode benchmark chart](chart.png)

- **Date / Time**: `2026-12-11 15:11–15:25 (UTC+8)`
- **Device**: `TB324ZC` (`QTI SM8850` / `canoe`, ARM64), Kernel `6.12.38-android16-5-g74ad46052215-ab14494108-4k`
- **Clients**: `honk-core` (`ba203d91`, `beta.15` + `perf(shadowsocks): bound staging read batch to caller buffer`) vs `sing-box 1.15.0-alpha.17-8fcca75` (eBPF `socket_assign` + SS-AEAD TCP `CloseWrite` fix), pinned to 2 CPU cores (`taskset 0c`)
- **Upstream**: `shoes 0.4.9` (`v0.4.9`, UDP relay queue 256 + Snell v6 64 KiB write chunk) in isolated `peer` netns (`taskset 40`), pure mount-free `unshare -n`
- **Protocol**: 8 randomized rounds × **7 modes** × (`main` + `udp`) = **112/112 phases passed**

## Memory, TCP Throughput & CPU Efficiency (8-Round Median)

| Metric | `base` | `honk_vless` | `sb_vless` | `VLESS Δ` | `honk_ss` | `sb_ss` | `SS Δ` | `honk_snell` | `sb_snell` | `Snell Δ` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| PSS Ready (MiB) | - | **24.47** | 56.45 | **-56.7%** | **22.77** | 54.55 | **-58.3%** | **22.89** | 57.20 | **-60.0%** |
| IPv4 bypass `tcp_bulk` (Gbps) | 49.60 | **41.91** | 44.64 | **-6.1%** | **41.97** | 44.27 | **-5.2%** | **44.55** | 44.65 | **-0.2%** |
| IPv4 relay `tcp_bulk` 1s U (Gbps) | 48.46 | **12.49** | 7.73 | **+61.5%** | **13.09** | 7.96 | **+64.4%** | **8.57** | 6.05 | **+41.8%** |
| IPv6 relay `tcp_bulk` 1s U (Gbps) | 43.86 | **12.23** | 8.09 | **+51.3%** | **12.88** | 8.02 | **+60.6%** | **8.50** | 6.23 | **+36.6%** |
| IPv4 relay `tcp_D_1` 1s D (Gbps) | 49.98 | **14.28** | 8.56 | **+66.9%** | **14.04** | 9.00 | **+56.0%** | **6.66** | 6.43 | **+3.6%** |
| IPv6 relay `tcp_D_1` 1s D (Gbps) | 44.84 | **13.98** | 8.61 | **+62.4%** | **13.69** | 8.64 | **+58.5%** | **6.47** | 6.24 | **+3.8%** |
| IPv4 relay `tcp_U_4` 4s U (Gbps) | 56.49 | **21.93** | 16.98 | **+29.1%** | **21.02** | 18.71 | **+12.3%** | **18.57** | 12.37 | **+50.1%** |
| IPv6 relay `tcp_U_4` 4s U (Gbps) | 49.74 | **19.89** | 19.29 | **+3.1%** | **21.08** | 17.94 | **+17.5%** | **18.09** | 12.99 | **+39.3%** |
| IPv4 relay `tcp_D_4` 4s D (Gbps) | 55.23 | **19.70** | 14.96 | **+31.7%** | **17.07** | 17.19 | **-0.7%** | **12.69** | 11.72 | **+8.3%** |
| IPv6 relay `tcp_D_4` 4s D (Gbps) | 49.92 | **20.89** | 16.63 | **+25.6%** | **18.47** | 17.81 | **+3.7%** | **13.03** | 11.37 | **+14.6%** |
| IPv4 bypass `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.00** | 0.10 | **-98.7%** | **0.00** | 0.11 | **-100.0%** | **0.00** | 0.10 | **-100.0%** |
| IPv4 relay `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.54** | 0.80 | **-33.0%** | **0.54** | 0.79 | **-31.9%** | **0.80** | 1.28 | **-37.6%** |
| IPv4 relay `tcp_D_4` CPU (CPU-s/GiB) | 0.00 | **0.50** | 0.72 | **-30.6%** | **0.50** | 0.60 | **-16.7%** | **0.72** | 0.82 | **-12.2%** |

## Latency & High-PPS UDP (8-Round Median)

| Metric | `base` | `honk_vless` | `sb_vless` | `honk_ss` | `sb_ss` | `honk_snell` | `sb_snell` |
|---|---:|---:|---:|---:|---:|---:|---:|
| IPv4 bypass `tcp_new` p50 (us) | 50.94 | 51.07 | 157.92 | 52.01 | 158.83 | 51.54 | 157.34 |
| IPv4 relay `tcp_new` p50 (us) | 51.04 | 1028.78 | 1007.50 | 319.27 | 219.77 | 415.05 | 385.81 |
| IPv6 relay `tcp_new` p50 (us) | 50.68 | 1093.67 | 1000.52 | 364.22 | 230.03 | 449.35 | 410.08 |
| IPv4 relay `udp_connected` p50 (us) | 15.47 | 259.27 | 139.69 | 245.29 | 232.42 | 283.98 | 229.06 |
| IPv4 `dns_udp_new` p50 (us) | 46.88 | 82.55 | 138.25 | 61.35 | 121.61 | 61.90 | 119.66 |
| IPv6 `dns_udp_new` p50 (us) | 44.48 | 74.30 | 124.17 | 64.19 | 109.58 | 60.29 | 114.97 |
| IPv4 UDP up 1200B@10k loss (%) | 0.00% | 0.00% | 7.25% | 0.00% | 7.96% | 0.00% | 6.31% |
| IPv4 UDP up 1200B@40k loss (%) | 0.00% | 0.38% | 61.56% | 0.00% | 60.07% | 0.49% | 62.35% |
| IPv4 UDP up 1200B@40k goodput (Mbps) | 383.85 | 382.26 | 148.49 | 383.50 | 153.26 | 381.70 | 145.19 |
| IPv4 UDP down 1200B@40k loss (%) | 0.00% | 0.00% | 0.00% | 0.00% | 0.00% | 0.07% | 0.00% |
| IPv4 UDP down 1200B@40k goodput (Mbps) | 384.29 | 383.75 | 383.80 | 383.39 | 383.55 | 383.37 | 383.60 |
