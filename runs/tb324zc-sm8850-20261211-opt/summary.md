# honk vs sing-box Real-Device Benchmark (Full 7 Modes) — TB324ZC (SM8850)

![TB324ZC (SM8850) 8-round 7-mode benchmark chart](chart.png)

- **Date**: `2026-12-11` (UTC+8)
- **Device**: `TB324ZC` (`QTI SM8850` / `canoe`, ARM64)
- **Kernel**: `6.12.38-android16-5-g74ad46052215-ab14494108-4k`
- **Clients**: `honk-core 0.1.0-beta.15` (`809394d`, lock-free SS UDP + 256 flow queue + deferred VLESS TCP header) vs `sing-box version 1.15.0-alpha.17-8fcca75` (eBPF `socket_assign` + SS-AEAD TCP `CloseWrite` fix), pinned to 2 CPU cores (`taskset 0c`)
- **Upstream**: `shoes 0.4.9` (`v0.4.9`, UDP relay queue 256 + Snell v6 64 KiB write chunk) in isolated `peer` netns (`taskset 40`), pure mount-free `unshare -n`
- **Protocol**: 8 randomized rounds × **7 modes** × (`main` + `udp`) = **112/112 phases passed**

## Memory, TCP Throughput & CPU Efficiency (8-Round Median)

| Metric | `base` | `honk_vless` | `sb_vless` | `VLESS Δ` | `honk_ss` | `sb_ss` | `SS Δ` | `honk_snell` | `sb_snell` | `Snell Δ` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| PSS Ready (MiB) | - | **24.42** | 56.79 | **-57.0%** | **22.72** | 55.49 | **-59.1%** | **23.05** | 55.67 | **-58.6%** |
| IPv4 bypass `tcp_bulk` (Gbps) | 47.58 | **42.25** | 45.23 | **-6.6%** | **41.57** | 45.77 | **-9.2%** | **41.83** | 47.97 | **-12.8%** |
| IPv4 relay `tcp_bulk` 1s U (Gbps) | 49.02 | **12.64** | 7.78 | **+62.5%** | **13.34** | 8.20 | **+62.7%** | **8.73** | 6.07 | **+43.7%** |
| IPv6 relay `tcp_bulk` 1s U (Gbps) | 43.02 | **12.49** | 8.61 | **+45.1%** | **12.44** | 8.32 | **+49.4%** | **9.06** | 6.38 | **+41.9%** |
| IPv4 relay `tcp_D_1` 1s D (Gbps) | 53.31 | **14.35** | 8.95 | **+60.3%** | **14.22** | 8.97 | **+58.5%** | **6.69** | 6.52 | **+2.5%** |
| IPv6 relay `tcp_D_1` 1s D (Gbps) | 45.38 | **14.02** | 8.95 | **+56.7%** | **13.65** | 8.86 | **+54.0%** | **6.42** | 6.31 | **+1.9%** |
| IPv4 relay `tcp_U_4` 4s U (Gbps) | 46.78 | **21.17** | 19.17 | **+10.4%** | **21.29** | 18.56 | **+14.7%** | **19.27** | 13.57 | **+42.0%** |
| IPv6 relay `tcp_U_4` 4s U (Gbps) | 48.41 | **19.26** | 18.33 | **+5.1%** | **17.91** | 19.55 | **-8.4%** | **19.36** | 13.62 | **+42.2%** |
| IPv4 relay `tcp_D_4` 4s D (Gbps) | 55.32 | **20.51** | 17.22 | **+19.1%** | **16.08** | 17.14 | **-6.2%** | **12.72** | 12.42 | **+2.4%** |
| IPv6 relay `tcp_D_4` 4s D (Gbps) | 50.07 | **20.09** | 16.95 | **+18.5%** | **17.76** | 17.37 | **+2.3%** | **11.28** | 12.32 | **-8.4%** |
| IPv4 bypass `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.00** | 0.10 | **-100.0%** | **0.00** | 0.10 | **-100.0%** | **0.00** | 0.10 | **-100.0%** |
| IPv4 relay `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.54** | 0.81 | **-32.7%** | **0.52** | 0.75 | **-31.3%** | **0.79** | 1.26 | **-37.5%** |
| IPv4 relay `tcp_D_4` CPU (CPU-s/GiB) | 0.00 | **0.52** | 0.62 | **-16.1%** | **0.52** | 0.64 | **-18.8%** | **0.72** | 0.80 | **-10.0%** |

## Latency, High-PPS UDP & DNS Audit (8-Round Median)

| Metric | `base` | `honk_vless` | `sb_vless` | `honk_ss` | `sb_ss` | `honk_snell` | `sb_snell` |
|---|---:|---:|---:|---:|---:|---:|---:|
| IPv4 bypass `tcp_new` p50 (us) | 50.99 | 51.12 | 155.23 | 51.09 | 156.33 | 48.67 | 154.92 |
| IPv4 relay `tcp_new` p50 (us) | 50.16 | 1028.91 | 1009.27 | 318.00 | 270.60 | 390.18 | 381.95 |
| IPv6 relay `tcp_new` p50 (us) | 50.31 | 1119.09 | 1090.36 | 315.89 | 336.02 | 404.14 | 382.29 |
| IPv4 relay `udp_connected` p50 (us) | 17.97 | 282.66 | 197.97 | 268.18 | 192.45 | 329.32 | 228.15 |
| IPv4 `dns_udp_new` p50 (us) | 40.23 | 64.30 | 149.09 | 78.49 | 118.18 | 52.66 | 128.07 |
| IPv6 `dns_udp_new` p50 (us) | 44.77 | 54.74 | 124.25 | 61.77 | 110.63 | 56.48 | 112.47 |
| IPv4 `dns_tcp_new` p50 (us) | 67.42 | 110.13 | 96.46 | 109.95 | 104.66 | 111.67 | 106.09 |
| IPv4 UDP up 1200B@10k loss (%) | 0.00% | 0.00% | 7.90% | 0.00% | 8.38% | 0.00% | 5.40% |
| IPv4 UDP up 1200B@40k loss (%) | 0.00% | 0.00% | 54.82% | 0.00% | 51.49% | 0.35% | 59.65% |
| IPv4 UDP up 1200B@40k goodput (Mbps) | 384.20 | 383.55 | 173.49 | 383.41 | 186.54 | 381.92 | 154.74 |
| IPv4 UDP down 1200B@40k loss (%) | 0.00% | 0.00% | 0.02% | 0.00% | 0.00% | 0.34% | 0.07% |
| IPv4 UDP down 1200B@40k goodput (Mbps) | 383.95 | 383.64 | 383.37 | 383.58 | 383.66 | 381.90 | 383.25 |
| DNS Hijack Source (IPv4/6 UDP/TCP) | 0/3072 | 3072/3072 | 3072/3072 | 3072/3072 | 3072/3072 | 3072/3072 | 3072/3072 |
