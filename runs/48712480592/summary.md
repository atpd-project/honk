# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.38 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 87.5 | 40.28 | 46.14 | 125.668 | 218502.8 / 2.82 | 25176.4 | 52925.7 / 0.928 | 52204.2 (0.955) | 36.69 |
| `singbox_ebpf_socket_assign_direct` | 151.7 | 65.55 | 105.05 | 83.922 | 130376.0 / 2.78 | 8591.8 | 38515.8 / 1.461 | 38677.4 (1.244) | 94.77 |
| `singbox_ebpf_packet_rewrite_direct` | 152.5 | 64.97 | 113.15 | 85.886 | 133837.5 / 2.71 | 8879.7 | 37780.7 / 1.417 | 43804.4 (1.153) | 100.65 |
| `singbox_tun_go_direct` | 194.2 | 62.51 | 91.15 | 79.897 | 120772.1 / 2.91 | 6112.5 | 42798.3 / 1.122 | 35580.9 (0.825) | 91.15 |
| `honk_vless_tls` | 109.7 | 50.72 | 50.77 | 22.978 | 90542.1 / 3.2 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 138.9 | 67.73 | 104.52 | 19.894 | 88681.9 / 3.44 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 124.8 | 64.54 | 104.15 | 18.964 | 83917.4 / 3.63 | - | - | - | - |
| `honk_ss_aead` | 104.2 | 47.29 | 47.48 | 26.176 | 91340.7 / 3.06 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 137.0 | 66.15 | 84.11 | 20.573 | 89126.9 / 3.33 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 137.7 | 62.95 | 82.08 | 20.477 | 83793.3 / 3.55 | - | - | - | - |
| `honk_snell_v6` | 87.1 | 48.51 | 49.45 | 21.495 | 60065.3 / 4.5 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 150.1 | 66.88 | 81.66 | 15.657 | 58343.1 / 5.3 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 138.3 | 64.81 | 78.88 | 15.297 | 56243.2 / 5.38 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +49.7% (honk better) | +67.6% (honk better) | -56.1% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +46.3% (honk better) | +63.3% (honk better) | -59.2% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +57.3% (honk better) | +80.9% (honk better) | -49.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +15.5% (honk better) | +2.1% (honk better) | -51.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +21.2% (honk better) | +7.9% (honk better) | -51.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +27.2% (honk better) | +2.5% (honk better) | -43.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +27.8% (honk better) | +9.0% (honk better) | -42.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +37.3% (honk better) | +3.0% (honk better) | -39.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +40.5% (honk better) | +6.8% (honk better) | -37.3% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 158
  bar [125.668, 83.922, 85.886, 79.897, 22.978, 19.894, 18.964, 26.176, 20.573, 20.477, 21.495, 15.657, 15.297]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 141
  bar [46.14, 105.05, 113.15, 91.15, 50.77, 104.52, 104.15, 47.48, 84.11, 82.08, 49.45, 81.66, 78.88]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 262203
  bar [218502.8, 130376.0, 133837.5, 120772.1, 90542.1, 88681.9, 83917.4, 91340.7, 89126.9, 83793.3, 60065.3, 58343.1, 56243.2]
```
