# honk vs sing-box Real-Device Benchmark — TB324ZC (SM8850)

![TB324ZC (SM8850) 8-round benchmark chart](chart.png)

- **Date**: `2026-12-11` (UTC+8)
- **Device**: `TB324ZC` (`QTI SM8850` / `canoe`, ARM64)
- **Kernel**: `6.12.38-android16-5-g74ad46052215-ab14494108-4k`
- **Clients**: `honk-core 0.1.0-beta.14-ec53a861` (eBPF TC) vs `sing-box version 1.15.0-alpha.17-4e265d1` (eBPF `socket_assign` only), pinned to 2 CPU cores (`taskset 0c`)
- **Upstream**: `shoes 0.4.8` (static musl arm64) in isolated `peer` netns (`taskset 40`), target probes (`measure` / `measure2`) in isolated `target` netns (`taskset 20`), pure mount-free `unshare -n`
- **Protocol**: 8 randomized rounds × 6 modes × (`main` + `udp`), 400 samples/round, 650 ms `tcp_bulk`, 256 MiB per `tcp_D_1`/`tcp_U_4`/`tcp_D_4`

## Memory, TCP Throughput & CPU Efficiency (8-Round Median)

| Metric | `base` | `honk_vless_tls` | `sb_vless_tls` | `VLESS Δ` | `honk_snell_v6` | `sb_snell_v6` | `Snell Δ` | `honk_ss_aead` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PSS Ready (MiB) | - | **24.56** | 56.40 | **-56.4%** | **22.92** | 56.04 | **-59.1%** | **22.56** |
| IPv4 bypass `tcp_bulk` (Gbps) | 49.87 | **41.80** | 42.81 | **-2.4%** | **42.61** | 42.69 | **-0.2%** | **44.05** |
| IPv4 relay `tcp_bulk` 1s U (Gbps) | 49.78 | **12.27** | 7.84 | **+56.4%** | **8.45** | 6.06 | **+39.3%** | **12.57** |
| IPv6 relay `tcp_bulk` 1s U (Gbps) | 47.83 | **11.81** | 7.17 | **+64.8%** | **8.40** | 5.64 | **+49.1%** | **12.21** |
| IPv4 relay `tcp_D_1` 1s D (Gbps) | 52.75 | **13.85** | 8.80 | **+57.3%** | **5.92** | 5.70 | **+3.9%** | **13.83** |
| IPv6 relay `tcp_D_1` 1s D (Gbps) | 46.00 | **13.90** | 8.81 | **+57.8%** | **5.81** | 5.73 | **+1.3%** | **13.92** |
| IPv4 relay `tcp_U_4` 4s U (Gbps) | 40.43 | **22.67** | 17.14 | **+32.3%** | **18.12** | 13.31 | **+36.2%** | **22.40** |
| IPv6 relay `tcp_U_4` 4s U (Gbps) | 37.82 | **21.60** | 17.23 | **+25.4%** | **18.07** | 13.10 | **+37.9%** | **21.86** |
| IPv4 relay `tcp_D_4` 4s D (Gbps) | 56.32 | **20.61** | 16.35 | **+26.1%** | **11.29** | 10.92 | **+3.4%** | **17.83** |
| IPv6 relay `tcp_D_4` 4s D (Gbps) | 50.14 | **21.29** | 15.05 | **+41.5%** | **11.65** | 10.47 | **+11.3%** | **17.49** |
| IPv4 bypass `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.00** | 0.11 | **-100.0%** | **0.00** | 0.10 | **-100.0%** | **0.00** |
| IPv4 relay `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.56** | 0.79 | **-28.8%** | **0.81** | 1.24 | **-34.6%** | **0.55** |
| IPv4 relay `tcp_D_4` CPU (CPU-s/GiB) | 0.00 | **0.50** | 0.64 | **-21.9%** | **0.82** | 0.88 | **-6.8%** | **0.52** |

## Latency, High-PPS UDP & DNS Audit (8-Round Median)

| Metric | `base` | `honk_vless_tls` | `sb_vless_tls` | `honk_snell_v6` | `sb_snell_v6` | `honk_ss_aead` |
|---|---:|---:|---:|---:|---:|---:|
| IPv4 bypass `tcp_new` p50 (us) | 51.38 | 48.91 | 160.50 | 51.90 | 161.38 | 52.47 |
| IPv4 relay `tcp_new` p50 (us) | 48.05 | 1312.06 | 1028.44 | 442.14 | 497.79 | 322.55 |
| IPv6 relay `tcp_new` p50 (us) | 51.69 | 1101.35 | 1022.27 | 456.07 | 423.75 | 333.52 |
| IPv4 relay `udp_connected` p50 (us) | 15.50 | 206.20 | 145.26 | 284.27 | 223.78 | 217.11 |
| IPv4 `dns_udp_new` p50 (us) | 46.41 | 62.34 | 135.50 | 55.10 | 143.54 | 69.84 |
| IPv6 `dns_udp_new` p50 (us) | 46.74 | 83.59 | 147.29 | 51.35 | 125.91 | 61.46 |
| IPv4 `dns_tcp_new` p50 (us) | 70.57 | 116.22 | 97.27 | 112.84 | 111.51 | 120.47 |
| IPv4 UDP up 1200B@10k loss (%) | 0.00% | 0.00% | 12.72% | 0.00% | 9.47% | 1.94% |
| IPv4 UDP up 1200B@40k loss (%) | 0.00% | 3.04% | 59.47% | 4.57% | 62.98% | 25.03% |
| IPv4 UDP up 1200B@40k goodput (Mbps) | 382.19 | 372.02 | 155.21 | 366.14 | 142.77 | 290.03 |
| IPv6 UDP up 1200B@40k loss (%) | 0.00% | 2.89% | 57.63% | 3.64% | 58.23% | 21.49% |
| DNS Hijack Source (IPv4/6 UDP/TCP) | 0/3072 | 3072/3072 | 3072/3072 | 3072/3072 | 3072/3072 | 3072/3072 |

> Note: `sb_ss_aead` (`sing-box` Shadowsocks outbound) failed `measure`'s TCP half-close (`CloseWrite()`) verification with `EOF` and was excluded from the 8-round `main` suite; `honk_ss_aead`, `sb_vless_tls`, and `sb_snell_v6` all propagated TCP half-close cleanly.
