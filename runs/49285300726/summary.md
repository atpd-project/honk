# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `41.78 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box) + shoes`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 110.4 | 55.79 | 55.86 | 130.175 | 132.128 | 0.1 | 190257.4 / 2.85 | 23866.0 | 58437.5 / 0.797 | 0.2 | 94268.3 (0.833) | 38.08 |
| `singbox_ebpf_socket_assign_direct` | 147.2 | 65.02 | 115.6 | 65.471 | 65.486 | 75.2 | 121996.9 / 2.89 | 8613.1 | 72515.5 / 0.975 | 145.4 | 36986.5 (1.06) | 105.76 |
| `singbox_tun_go_direct` | 188.1 | 61.74 | 86.7 | 64.025 | 65.067 | 75.9 | 113549.0 / 3.04 | 6482.0 | 68124.0 / 1.165 | 48.6 | 36293.1 (0.791) | 86.7 |
| `honk_vless_tls` | 92.5 | 52.06 | 54.08 | 19.53 | 19.441 | 105.0 | 81313.8 / 3.41 | 2909.3 | - | - | - | - |
| `honk_shoes_vless_tls` | 110.7 | 53.42 | 55.72 | 21.772 | 25.735 | 114.0 | 85737.7 / 3.39 | 2563.1 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.9 | 66.37 | 113.38 | 17.291 | 16.826 | 142.8 | 77070.9 / 4.06 | 2064.2 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 139.3 | 62.98 | 102.33 | 17.096 | 16.424 | 145.9 | 72654.7 / 4.82 | 1980.0 | - | - | - | - |
| `honk_vless_vision` | 84.4 | 52.23 | 62.04 | 19.088 | 18.481 | 133.0 | 77111.8 / 3.57 | 2889.4 | - | - | - | - |
| `honk_shoes_vless_vision` | 105.4 | 58.39 | 64.26 | 20.718 | 20.603 | 145.0 | 81028.3 / 3.37 | 2521.8 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 149.3 | 66.24 | 109.32 | 16.938 | 16.397 | 148.3 | 76497.9 / 4.15 | 3117.3 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 134.2 | 63.03 | 100.37 | 16.66 | 15.948 | 150.7 | 72994.3 / 4.23 | 2887.9 | - | - | - | - |
| `honk_ss_aead` | 87.2 | 56.43 | 56.43 | 22.573 | 19.712 | 141.2 | 84427.7 / 3.28 | 3148.7 | - | - | - | - |
| `honk_shoes_ss_aead` | 89.3 | 43.92 | 54.62 | 23.762 | 18.772 | 141.4 | 84321.4 / 3.35 | 3116.2 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 135.2 | 64.75 | 89.42 | 17.176 | 16.748 | 146.8 | 77702.3 / 3.84 | 10088.0 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 134.7 | 61.34 | 78.0 | 16.907 | 15.88 | 146.7 | 72944.8 / 4.14 | 7730.4 | - | - | - | - |
| `honk_ss_2022` | 88.3 | 43.9 | 49.07 | 21.673 | 15.757 | 159.8 | 80780.7 / 3.38 | 3067.6 | - | - | - | - |
| `singbox_ebpf_ss_2022` | 141.4 | 65.31 | 90.19 | 18.378 | 20.391 | 136.4 | 76025.3 / 3.96 | 8276.3 | - | - | - | - |
| `singbox_tun_go_ss_2022` | 135.1 | 63.08 | 80.04 | 17.757 | 19.419 | 138.2 | 71752.5 / 4.2 | 6681.3 | - | - | - | - |
| `honk_snell_v6` | 101.0 | 44.57 | 57.43 | 20.326 | 14.313 | 163.7 | 62082.2 / 4.28 | 3359.3 | - | - | - | - |
| `honk_shoes_snell_v6` | 108.9 | 58.34 | 58.34 | 20.685 | 12.786 | 153.3 | 59892.8 / 4.45 | 1509.8 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 135.4 | 66.05 | 86.84 | 14.911 | 14.243 | 183.8 | 58018.1 / 5.27 | 4075.1 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 137.6 | 61.46 | 76.55 | 14.671 | 13.889 | 184.6 | 56041.5 / 5.47 | 3464.3 | - | - | - | - |
| `honk_hy2` | 104.8 | 50.7 | 63.81 | 3.279 | 4.626 | 106.3 | 73574.6 / 3.61 | 13726.9 | - | - | - | - |
| `honk_shoes_hy2` | 89.7 | 45.45 | 58.04 | 3.201 | 5.541 | 120.1 | 76974.8 / 3.4 | 14662.5 | - | - | - | - |
| `singbox_ebpf_hy2` | 152.4 | 68.0 | 110.16 | 3.587 | 3.584 | 141.7 | 67511.1 / 3.92 | 13087.2 | - | - | - | - |
| `singbox_tun_go_hy2` | 139.0 | 65.25 | 102.07 | 3.455 | 3.585 | 141.9 | 65060.8 / 4.07 | 9569.4 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | 130.18G / 190.3k / 55.9M | 65.47G / 122.0k / 115.6M | 64.03G / 113.5k / 86.7M |
| **VLESS+TLS** | 19.53G / 81.3k / 54.1M | 17.29G / 77.1k / 113.4M | 17.10G / 72.7k / 102.3M |
| **VLESS+Vision** | 19.09G / 77.1k / 62.0M | 16.94G / 76.5k / 109.3M | 16.66G / 73.0k / 100.4M |
| **SS AEAD** | 22.57G / 84.4k / 56.4M | 17.18G / 77.7k / 89.4M | 16.91G / 72.9k / 78.0M |
| **SS-2022** | 21.67G / 80.8k / 49.1M | 18.38G / 76.0k / 90.2M | 17.76G / 71.8k / 80.0M |
| **Snell v6** | 20.33G / 62.1k / 57.4M | 14.91G / 58.0k / 86.8M | 14.67G / 56.0k / 76.5M |
| **Hysteria2** | 3.28G / 73.6k / 63.8M | 3.59G / 67.5k / 110.2M | 3.46G / 65.1k / 102.1M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +98.8% (honk better) | +56.0% (honk better) | -51.7% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +103.3% (honk better) | +67.6% (honk better) | -35.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +12.9% (honk better) | +5.5% (honk better) | -52.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.2% (honk better) | +11.9% (honk better) | -47.2% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +12.7% (honk better) | +0.8% (honk better) | -43.2% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +14.6% (honk better) | +5.6% (honk better) | -38.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +31.4% (honk better) | +8.7% (honk better) | -36.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +33.5% (honk better) | +15.7% (honk better) | -27.7% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +17.9% (honk better) | +6.3% (honk better) | -45.6% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +22.1% (honk better) | +12.6% (honk better) | -38.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +36.3% (honk better) | +7.0% (honk better) | -33.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +38.5% (honk better) | +10.8% (honk better) | -25.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | -8.6% (sing-box better) | +9.0% (honk better) | -42.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | -5.1% (sing-box better) | +13.1% (honk better) | -37.5% (honk better) |

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 19.530 | 21.772 | -10.3% | 19.441 | 25.735 | -24.5% | 81313.8 | 85737.7 | -5.2% | 2909.3 | 2563.1 | +13.5% |
| **VLESS+Vision** | 19.088 | 20.718 | -7.9% | 18.481 | 20.603 | -10.3% | 77111.8 | 81028.3 | -4.8% | 2889.4 | 2521.8 | +14.6% |
| **SS AEAD** | 22.573 | 23.762 | -5.0% | 19.712 | 18.772 | +5.0% | 84427.7 | 84321.4 | +0.1% | 3148.7 | 3116.2 | +1.0% |
| **Snell v6** | 20.326 | 20.685 | -1.7% | 14.313 | 12.786 | +11.9% | 62082.2 | 59892.8 | +3.7% | 3359.3 | 1509.8 | +122.5% |
| **Hysteria2** | 3.279 | 3.201 | +2.4% | 4.626 | 5.541 | -16.5% | 73574.6 | 76974.8 | -4.4% | 13726.9 | 14662.5 | -6.4% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 163
  bar [130.175, 65.471, 64.025, 19.53, 21.772, 17.291, 17.096, 19.088, 20.718, 16.938, 16.66, 22.573, 23.762, 17.176, 16.907, 21.673, 18.378, 17.757, 20.326, 20.685, 14.911, 14.671, 3.279, 3.201, 3.587, 3.455]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 144
  bar [55.86, 115.6, 86.7, 54.08, 55.72, 113.38, 102.33, 62.04, 64.26, 109.32, 100.37, 56.43, 54.62, 89.42, 78.0, 49.07, 90.19, 80.04, 57.43, 58.34, 86.84, 76.55, 63.81, 58.04, 110.16, 102.07]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 228308
  bar [190257.4, 121996.9, 113549.0, 81313.8, 85737.7, 77070.9, 72654.7, 77111.8, 81028.3, 76497.9, 72994.3, 84427.7, 84321.4, 77702.3, 72944.8, 80780.7, 76025.3, 71752.5, 62082.2, 59892.8, 58018.1, 56041.5, 73574.6, 76974.8, 67511.1, 65060.8]
```
