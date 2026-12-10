# honk vs sing-box Real-Device Benchmark — Lenovo Legion Y700 Gen 3 (TB324ZC)

![Y700 Gen 3 8-round benchmark chart](chart.png)

- **Device**: Lenovo Legion Y700 Gen 3 (`TB324ZC`, Snapdragon 8 Gen 3 ARM64)
- **Kernel**: `6.12.38-android16-5-g74ad46052215-ab14494108-4k`
- **Clients**: `honk-core 0.1.0-beta.13` (+ `81e3da39` netlink netns fix, eBPF TC) vs `sing-box 1.15.0-alpha.17-4e265d1` (eBPF `socket_assign` only), pinned to 2 CPU cores (`taskset 0c`)
- **Upstream**: `shoes v0.4.7` (static musl arm64) in isolated `peer` netns (`taskset 40`), target probes (`measure` / `measure2`) in isolated `target` netns (`taskset 20`), pure mount-free `unshare -n`
- **Protocol**: 8 randomized rounds × 6 modes × (`main` + `udp`), 400 samples/round, 650 ms `tcp_bulk`, 256 MiB per `tcp_D_1`/`tcp_U_4`/`tcp_D_4`

## Memory, TCP Throughput & CPU Efficiency (8-Round Median)

| Metric | `base` | `honk_vless_tls` | `sb_vless_tls` | `VLESS Δ` | `honk_snell_v6` | `sb_snell_v6` | `Snell Δ` | `honk_ss_aead` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PSS Ready (MiB) | - | **24.25** | 56.61 | **-57.2%** | **22.93** | 56.07 | **-59.1%** | **22.54** |
| IPv4 bypass `tcp_bulk` (Gbps) | 49.30 | 41.36 | 49.59 | -16.6% | 40.68 | 47.98 | -15.2% | 44.03 |
| IPv4 relay `tcp_bulk` 1s U (Gbps) | 49.10 | **12.70** | 8.53 | **+48.9%** | **8.71** | 6.15 | **+41.6%** | **12.81** |
| IPv6 relay `tcp_bulk` 1s U (Gbps) | 42.63 | **11.80** | 8.35 | **+41.3%** | **8.45** | 6.65 | **+27.1%** | **12.65** |
| IPv4 relay `tcp_D_1` 1s D (Gbps) | 37.29 | **14.02** | 8.91 | **+57.4%** | **6.21** | 5.87 | **+5.8%** | **13.24** |
| IPv6 relay `tcp_D_1` 1s D (Gbps) | 35.29 | **13.82** | 8.76 | **+57.8%** | **6.04** | 5.75 | **+5.0%** | **12.93** |
| IPv4 relay `tcp_U_4` 4s U (Gbps) | 39.73 | **21.27** | 18.80 | **+13.1%** | **19.44** | 13.13 | **+48.1%** | **20.87** |
| IPv6 relay `tcp_U_4` 4s U (Gbps) | 37.38 | **20.15** | 17.44 | **+15.5%** | **19.01** | 12.31 | **+54.4%** | **20.84** |
| IPv4 relay `tcp_D_4` 4s D (Gbps) | 38.79 | **21.17** | 16.81 | **+25.9%** | **12.14** | 11.30 | **+7.4%** | **16.27** |
| IPv6 relay `tcp_D_4` 4s D (Gbps) | 37.43 | **21.59** | 16.60 | **+30.1%** | **12.21** | 10.82 | **+12.8%** | **17.15** |
| IPv4 bypass `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.00** | 0.09 | -100% | **0.00** | 0.10 | -100% | **0.00** |
| IPv4 relay `tcp_bulk` CPU (CPU-s/GiB) | 0.00 | **0.60** | 0.74 | **-18.9%** | **0.82** | 1.23 | **-33.3%** | **0.56** |
| IPv4 relay `tcp_D_4` CPU (CPU-s/GiB) | 0.00 | **0.48** | 0.64 | **-25.0%** | **0.72** | 0.84 | **-14.3%** | **0.52** |

## Latency, High-PPS UDP & DNS Audit (8-Round Median)

| Metric | `base` | `honk_vless_tls` | `sb_vless_tls` | `honk_snell_v6` | `sb_snell_v6` | `honk_ss_aead` |
|---|---:|---:|---:|---:|---:|---:|
| IPv4 bypass `tcp_new` p50 (us) | 50.16 | **50.65** | 152.92 | **50.16** | 158.18 | **50.52** |
| IPv4 relay `tcp_new` p50 (us) | 47.86 | 1035.21 | **1003.85** | 416.98 | **374.64** | **318.18** |
| IPv6 relay `tcp_new` p50 (us) | 49.22 | **1043.23** | 1212.94 | 411.93 | **355.16** | **319.35** |
| IPv4 relay `udp_connected` p50 (us) | 15.47 | 227.79 | **140.39** | 320.42 | **215.94** | 243.44 |
| IPv4 `dns_udp_new` p50 (us) | 44.09 | **65.36** | 144.82 | **64.43** | 121.64 | **67.03** |
| IPv6 `dns_udp_new` p50 (us) | 43.72 | **51.88** | 143.18 | **50.49** | 114.61 | **44.35** |
| IPv4 `dns_tcp_new` p50 (us) | 68.78 | 112.66 | **108.75** | 113.88 | **95.10** | 113.20 |
| IPv4 UDP up 1200B@10k loss (%) | 0.00 | **0.00%** | 6.72% | **0.00%** | 6.03% | 0.09% |
| IPv4 UDP up 1200B@40k loss (%) | 0.00 | **3.62%** | 54.33% | **3.89%** | 56.41% | 25.42% |
| IPv4 UDP up 1200B@40k goodput (Mbps) | 383.59 | **373.42** | 181.11 | **372.29** | 161.09 | 287.63 |
| IPv6 UDP up 1200B@40k loss (%) | 0.00 | **3.69%** | 57.07% | **4.47%** | 55.43% | 23.25% |
| DNS Hijack Source (IPv4/6 UDP/TCP) | 0/384 | **384/384** | **384/384** | **384/384** | **384/384** | **384/384** |

> Note: `sb_ss_aead` (`sing-box` Shadowsocks outbound, both `aes-128-gcm` and `2022-blake3-aes-128-gcm`) failed `measure`'s TCP half-close (`CloseWrite()`) verification with `EOF` and was excluded from the 8-round `main` suite; `honk_ss_aead`, `sb_vless_tls`, and `sb_snell_v6` all propagated TCP half-close cleanly.
