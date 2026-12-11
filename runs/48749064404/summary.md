# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.46 MiB` | **sing-box binary**: `84.13 MiB` (`sing-box version testing-ebpf-8fcca75`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 80.4 | 45.66 | 45.95 | 126.865 | 182402.2 / 2.77 | 29556.9 | 55569.7 / 0.84 | 66135.5 (0.714) | 36.5 |
| `singbox_ebpf_socket_assign_direct` | 151.6 | 63.56 | 101.79 | 62.729 | 119386.6 / 2.94 | 7568.6 | 70152.5 / 1.03 | 36491.3 (1.131) | 95.66 |
| `singbox_ebpf_packet_rewrite_direct` | 149.9 | 62.83 | 110.46 | 63.63 | 121912.7 / 2.88 | 8565.3 | 72632.2 / 1.039 | 40744.8 (1.019) | 101.08 |
| `singbox_tun_go_direct` | 194.5 | 60.73 | 84.29 | 59.695 | 109479.7 / 3.12 | 6134.8 | 66975.1 / 1.289 | 34952.9 (0.873) | 84.29 |
| `honk_vless_tls` | 115.3 | 58.22 | 58.48 | 20.881 | 83259.2 / 3.69 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 138.1 | 64.55 | 103.97 | 18.708 | 81764.9 / 3.62 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 135.7 | 62.98 | 101.09 | 18.189 | 77588.9 / 3.88 | - | - | - | - |
| `honk_vless_vision` | 80.3 | 57.77 | 58.62 | 20.452 | 78783.1 / 3.56 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 163.8 | 64.33 | 102.64 | 18.151 | 81770.6 / 3.58 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 135.4 | 62.79 | 102.14 | 17.444 | 76514.4 / 3.92 | - | - | - | - |
| `honk_ss_aead` | 81.2 | 41.98 | 45.03 | 22.967 | 83559.6 / 3.36 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 139.4 | 64.55 | 82.86 | 19.154 | 81618.6 / 3.61 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 135.6 | 61.82 | 80.05 | 19.478 | 79783.0 / 3.66 | - | - | - | - |
| `honk_snell_v6` | 84.7 | 42.26 | 48.65 | 20.172 | 57220.9 / 4.68 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 150.3 | 64.57 | 79.71 | 14.915 | 56085.7 / 5.33 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 149.0 | 61.96 | 76.87 | 14.525 | 54355.1 / 5.57 | - | - | - | - |
| `honk_hy2` | 89.4 | 51.18 | 51.18 | 1.796 | 75084.4 / 3.36 | - | - | - | - |
| `singbox_ebpf_hy2` | 152.2 | 67.84 | 103.71 | 2.684 | 72042.9 / 3.62 | - | - | - | - |
| `singbox_tun_go_hy2` | 139.1 | 64.76 | 102.02 | 3.106 | 69517.1 / 3.85 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +102.2% (honk better) | +52.8% (honk better) | -54.9% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +99.4% (honk better) | +49.6% (honk better) | -58.4% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +112.5% (honk better) | +66.6% (honk better) | -45.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +11.6% (honk better) | +1.8% (honk better) | -43.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.8% (honk better) | +7.3% (honk better) | -42.2% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +12.7% (honk better) | -3.7% (sing-box better) | -42.9% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +17.2% (honk better) | +3.0% (honk better) | -42.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +19.9% (honk better) | +2.4% (honk better) | -45.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +17.9% (honk better) | +4.7% (honk better) | -43.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +35.2% (honk better) | +2.0% (honk better) | -39.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +38.9% (honk better) | +5.3% (honk better) | -36.7% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | -33.1% (sing-box better) | +4.2% (honk better) | -50.7% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | -42.2% (sing-box better) | +8.0% (honk better) | -49.8% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 159
  bar [126.865, 62.729, 63.63, 59.695, 20.881, 18.708, 18.189, 20.452, 18.151, 17.444, 22.967, 19.154, 19.478, 20.172, 14.915, 14.525, 1.796, 2.684, 3.106]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 138
  bar [45.95, 101.79, 110.46, 84.29, 58.48, 103.97, 101.09, 58.62, 102.64, 102.14, 45.03, 82.86, 80.05, 48.65, 79.71, 76.87, 51.18, 103.71, 102.02]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 218882
  bar [182402.2, 119386.6, 121912.7, 109479.7, 83259.2, 81764.9, 77588.9, 78783.1, 81770.6, 76514.4, 83559.6, 81618.6, 79783.0, 57220.9, 56085.7, 54355.1, 75084.4, 72042.9, 69517.1]
```
