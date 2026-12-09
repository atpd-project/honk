# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `29.82 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-0a65327`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 91.9 | 41.74 | 43.83 | 124.754 | 213831.8 / 3.05 | 25789.7 | 52093.6 / 0.934 | 49496.2 (0.969) | 39.14 |
| `singbox_ebpf_socket_assign_direct` | 139.5 | 65.91 | 105.41 | 78.809 | 127018.7 / 2.84 | 7868.0 | 37857.9 / 1.451 | 38446.8 (1.252) | 94.95 |
| `singbox_ebpf_packet_rewrite_direct` | 152.4 | 64.56 | 111.36 | 74.813 | 127663.9 / 2.84 | 8676.6 | 38362.9 / 1.467 | 42051.2 (1.144) | 100.67 |
| `singbox_tun_go_direct` | 198.6 | 63.14 | 87.9 | 73.891 | 117938.2 / 2.99 | 5665.5 | 41668.2 / 1.163 | 35126.7 (0.845) | 87.9 |
| `honk_vless_tls` | 95.6 | 53.27 | 62.14 | 19.31 | 74401.6 / 4.0 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 157.3 | 67.19 | 104.13 | 17.933 | 79775.4 / 3.94 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 140.9 | 63.79 | 101.32 | 17.686 | 76324.2 / 4.05 | - | - | - | - |
| `honk_ss_aead` | 92.6 | 43.69 | 51.7 | 19.637 | 78251.1 / 3.61 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 154.0 | 66.18 | 83.73 | 17.52 | 80953.6 / 3.74 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 125.0 | 63.12 | 80.84 | 17.263 | 76715.4 / 3.97 | - | - | - | - |
| `honk_snell_v6` | 105.8 | 44.71 | 52.59 | 15.321 | 53827.1 / 5.45 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 139.2 | 68.16 | 82.99 | 11.558 | 53678.8 / 6.05 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 153.6 | 63.55 | 78.23 | 11.283 | 51709.8 / 6.31 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +58.3% (honk better) | +68.3% (honk better) | -58.4% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +66.8% (honk better) | +67.5% (honk better) | -60.6% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +68.8% (honk better) | +81.3% (honk better) | -50.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +7.7% (honk better) | -6.7% (sing-box better) | -40.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +9.2% (honk better) | -2.5% (sing-box better) | -38.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +12.1% (honk better) | -3.3% (sing-box better) | -38.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +13.8% (honk better) | +2.0% (honk better) | -36.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +32.6% (honk better) | +0.3% (honk better) | -36.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +35.8% (honk better) | +4.1% (honk better) | -32.8% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 156
  bar [124.754, 78.809, 74.813, 73.891, 19.31, 17.933, 17.686, 19.637, 17.52, 17.263, 15.321, 11.558, 11.283]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 139
  bar [43.83, 105.41, 111.36, 87.9, 62.14, 104.13, 101.32, 51.7, 83.73, 80.84, 52.59, 82.99, 78.23]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 256598
  bar [213831.8, 127018.7, 127663.9, 117938.2, 74401.6, 79775.4, 76324.2, 78251.1, 80953.6, 76715.4, 53827.1, 53678.8, 51709.8]
```
