# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.63 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 100.9 | 45.82 | 45.82 | 131.573 | 0.2 | 186396.0 / 3.01 | 29799.9 | 56062.2 / 0.847 | 0.2 | 87176.0 (0.926) | 35.41 |
| `singbox_ebpf_socket_assign_direct` | 137.4 | 65.28 | 116.22 | 62.661 | 81.2 | 119322.0 / 2.87 | 9041.0 | 71060.6 / 0.995 | 147.7 | 36778.3 (1.059) | 104.84 |
| `singbox_tun_go_direct` | 205.3 | 62.16 | 85.28 | 62.945 | 83.5 | 111410.2 / 3.08 | 6137.2 | 69374.0 / 1.182 | 49.5 | 35613.4 (0.821) | 85.28 |
| `honk_vless_tls` | 89.2 | 57.0 | 57.0 | 19.71 | 101.6 | 80795.2 / 3.45 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.9 | 66.37 | 105.73 | 17.76 | 123.2 | 76935.3 / 4.08 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 135.6 | 62.66 | 102.7 | 16.979 | 125.8 | 73118.4 / 4.2 | - | - | - | - | - |
| `honk_vless_vision` | 90.0 | 42.61 | 49.4 | 19.575 | 123.1 | 76993.3 / 3.51 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 150.8 | 66.43 | 109.75 | 16.478 | 136.7 | 75486.1 / 4.07 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 165.4 | 62.92 | 105.95 | 16.094 | 137.6 | 72156.4 / 4.28 | - | - | - | - | - |
| `honk_ss_aead` | 90.0 | 47.28 | 47.52 | 21.767 | 104.6 | 83872.1 / 3.33 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 136.5 | 65.49 | 87.42 | 16.792 | 123.8 | 76707.4 / 3.88 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 136.1 | 62.35 | 79.6 | 16.641 | 121.9 | 72575.2 / 4.14 | - | - | - | - | - |
| `honk_ss_2022` | 88.2 | 46.94 | 47.33 | 22.298 | 105.1 | 81961.6 / 3.37 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 136.2 | 65.37 | 90.6 | 18.301 | 124.4 | 75276.2 / 3.98 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 133.3 | 61.95 | 79.8 | 17.639 | 126.7 | 71976.4 / 4.16 | - | - | - | - | - |
| `honk_snell_v6` | 90.8 | 46.97 | 47.34 | 20.494 | 148.9 | 62473.6 / 4.27 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 152.1 | 65.69 | 86.48 | 14.849 | 176.5 | 58080.4 / 5.28 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 135.5 | 62.41 | 77.0 | 14.428 | 175.8 | 56018.5 / 5.53 | - | - | - | - | - |
| `honk_hy2` | 93.2 | 41.91 | 62.15 | 3.369 | 105.1 | 74063.1 / 3.5 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 154.4 | 67.68 | 112.85 | 3.548 | 126.9 | 66309.9 / 3.93 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 139.1 | 64.97 | 98.72 | 3.447 | 128.3 | 64961.4 / 4.02 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | 131.57G / 186.4k / 45.8M | 62.66G / 119.3k / 116.2M | 62.95G / 111.4k / 85.3M |
| **VLESS+TLS** | 19.71G / 80.8k / 57.0M | 17.76G / 76.9k / 105.7M | 16.98G / 73.1k / 102.7M |
| **VLESS+Vision** | 19.57G / 77.0k / 49.4M | 16.48G / 75.5k / 109.8M | 16.09G / 72.2k / 106.0M |
| **SS AEAD** | 21.77G / 83.9k / 47.5M | 16.79G / 76.7k / 87.4M | 16.64G / 72.6k / 79.6M |
| **SS-2022** | 22.30G / 82.0k / 47.3M | 18.30G / 75.3k / 90.6M | 17.64G / 72.0k / 79.8M |
| **Snell v6** | 20.49G / 62.5k / 47.3M | 14.85G / 58.1k / 86.5M | 14.43G / 56.0k / 77.0M |
| **Hysteria2** | 3.37G / 74.1k / 62.1M | 3.55G / 66.3k / 112.8M | 3.45G / 65.0k / 98.7M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +110.0% (honk better) | +56.2% (honk better) | -60.6% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +109.0% (honk better) | +67.3% (honk better) | -46.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +11.0% (honk better) | +5.0% (honk better) | -46.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +16.1% (honk better) | +10.5% (honk better) | -44.5% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +18.8% (honk better) | +2.0% (honk better) | -55.0% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +21.6% (honk better) | +6.7% (honk better) | -53.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +29.6% (honk better) | +9.3% (honk better) | -45.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +30.8% (honk better) | +15.6% (honk better) | -40.3% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +21.8% (honk better) | +8.9% (honk better) | -47.8% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +26.4% (honk better) | +13.9% (honk better) | -40.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +38.0% (honk better) | +7.6% (honk better) | -45.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +42.0% (honk better) | +11.5% (honk better) | -38.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | -5.0% (sing-box better) | +11.7% (honk better) | -44.9% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | -2.3% (sing-box better) | +14.0% (honk better) | -37.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 165
  bar [131.573, 62.661, 62.945, 19.71, 17.76, 16.979, 19.575, 16.478, 16.094, 21.767, 16.792, 16.641, 22.298, 18.301, 17.639, 20.494, 14.849, 14.428, 3.369, 3.548, 3.447]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 145
  bar [45.82, 116.22, 85.28, 57.0, 105.73, 102.7, 49.4, 109.75, 105.95, 47.52, 87.42, 79.6, 47.33, 90.6, 79.8, 47.34, 86.48, 77.0, 62.15, 112.85, 98.72]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 223675
  bar [186396.0, 119322.0, 111410.2, 80795.2, 76935.3, 73118.4, 76993.3, 75486.1, 72156.4, 83872.1, 76707.4, 72575.2, 81961.6, 75276.2, 71976.4, 62473.6, 58080.4, 56018.5, 74063.1, 66309.9, 64961.4]
```
