# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.60 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 98.3 | 39.05 | 42.52 | 130.112 | 0.2 | 187123.6 / 2.96 | 30521.9 | 56651.7 / 0.82 | 0.2 | 90591.5 (0.818) | 34.54 |
| `singbox_ebpf_socket_assign_direct` | 135.5 | 64.72 | 114.57 | 62.865 | 81.0 | 119563.9 / 2.92 | 8669.3 | 70219.7 / 1.048 | 147.5 | 36451.7 (1.102) | 112.86 |
| `singbox_tun_go_direct` | 192.4 | 61.28 | 89.5 | 60.3 | 80.5 | 110390.9 / 3.03 | 6147.1 | 69257.8 / 1.23 | 49.4 | 35511.9 (0.835) | 89.5 |
| `honk_vless_tls` | 90.1 | 45.36 | 52.38 | 17.288 | 81.3 | 79223.5 / 3.51 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 153.8 | 66.43 | 117.3 | 17.197 | 124.1 | 75543.8 / 4.18 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 140.9 | 63.39 | 104.23 | 16.54 | 124.7 | 72696.7 / 4.32 | - | - | - | - | - |
| `honk_vless_vision` | 87.1 | 42.47 | 49.47 | 18.443 | 96.5 | 75220.6 / 3.58 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 149.4 | 66.2 | 112.04 | 16.471 | 136.8 | 76042.9 / 4.09 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 135.7 | 62.89 | 105.77 | 15.857 | 135.9 | 71454.4 / 4.34 | - | - | - | - | - |
| `honk_ss_aead` | 88.3 | 46.59 | 46.92 | 21.345 | 98.6 | 81935.8 / 3.28 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 149.6 | 65.03 | 89.65 | 16.877 | 123.1 | 76787.1 / 3.88 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 134.6 | 61.55 | 80.52 | 16.529 | 122.5 | 72662.7 / 4.16 | - | - | - | - | - |
| `honk_ss_2022` | 92.1 | 44.47 | 45.04 | 21.099 | 97.3 | 81799.5 / 3.34 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 150.3 | 65.46 | 89.18 | 18.654 | 124.4 | 74981.0 / 3.95 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 135.5 | 61.71 | 80.26 | 18.483 | 124.2 | 72131.6 / 4.22 | - | - | - | - | - |
| `honk_snell_v6` | 87.9 | 46.77 | 50.9 | 15.653 | 102.4 | 63064.0 / 4.2 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 136.8 | 65.74 | 86.91 | 12.3 | 155.0 | 57510.3 / 5.42 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 139.2 | 62.7 | 76.92 | 12.042 | 155.3 | 55632.7 / 5.56 | - | - | - | - | - |
| `honk_hy2` | 104.4 | 47.04 | 71.14 | 3.121 | 115.8 | 74622.2 / 3.39 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 140.1 | 68.09 | 115.67 | 3.47 | 126.6 | 67514.5 / 3.85 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 151.8 | 64.52 | 103.7 | 3.419 | 126.3 | 64582.3 / 4.03 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | 130.11G / 187.1k / 42.5M | 62.87G / 119.6k / 114.6M | 60.30G / 110.4k / 89.5M |
| **VLESS+TLS** | 17.29G / 79.2k / 52.4M | 17.20G / 75.5k / 117.3M | 16.54G / 72.7k / 104.2M |
| **VLESS+Vision** | 18.44G / 75.2k / 49.5M | 16.47G / 76.0k / 112.0M | 15.86G / 71.5k / 105.8M |
| **SS AEAD** | 21.34G / 81.9k / 46.9M | 16.88G / 76.8k / 89.7M | 16.53G / 72.7k / 80.5M |
| **SS-2022** | 21.10G / 81.8k / 45.0M | 18.65G / 75.0k / 89.2M | 18.48G / 72.1k / 80.3M |
| **Snell v6** | 15.65G / 63.1k / 50.9M | 12.30G / 57.5k / 86.9M | 12.04G / 55.6k / 76.9M |
| **Hysteria2** | 3.12G / 74.6k / 71.1M | 3.47G / 67.5k / 115.7M | 3.42G / 64.6k / 103.7M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +107.0% (honk better) | +56.5% (honk better) | -62.9% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +115.8% (honk better) | +69.5% (honk better) | -52.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +0.5% (honk better) | +4.9% (honk better) | -55.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +4.5% (honk better) | +9.0% (honk better) | -49.7% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +12.0% (honk better) | -1.1% (sing-box better) | -55.8% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +16.3% (honk better) | +5.3% (honk better) | -53.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +26.5% (honk better) | +6.7% (honk better) | -47.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +29.1% (honk better) | +12.8% (honk better) | -41.7% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +13.1% (honk better) | +9.1% (honk better) | -49.5% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +14.2% (honk better) | +13.4% (honk better) | -43.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +27.3% (honk better) | +9.7% (honk better) | -41.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +30.0% (honk better) | +13.4% (honk better) | -33.8% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | -10.1% (sing-box better) | +10.5% (honk better) | -38.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | -8.7% (sing-box better) | +15.5% (honk better) | -31.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 163
  bar [130.112, 62.865, 60.3, 17.288, 17.197, 16.54, 18.443, 16.471, 15.857, 21.345, 16.877, 16.529, 21.099, 18.654, 18.483, 15.653, 12.3, 12.042, 3.121, 3.47, 3.419]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 146
  bar [42.52, 114.57, 89.5, 52.38, 117.3, 104.23, 49.47, 112.04, 105.77, 46.92, 89.65, 80.52, 45.04, 89.18, 80.26, 50.9, 86.91, 76.92, 71.14, 115.67, 103.7]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 224548
  bar [187123.6, 119563.9, 110390.9, 79223.5, 75543.8, 72696.7, 75220.6, 76042.9, 71454.4, 81935.8, 76787.1, 72662.7, 81799.5, 74981.0, 72131.6, 63064.0, 57510.3, 55632.7, 74622.2, 67514.5, 64582.3]
```
