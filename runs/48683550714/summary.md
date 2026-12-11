# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.37 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 100.2 | 42.6 | 44.2 | 120.751 | 214174.6 / 2.64 | 30964.7 | 51224.1 / 0.961 | 49687.8 (1.015) | 39.62 |
| `singbox_ebpf_socket_assign_direct` | 142.5 | 63.75 | 102.88 | 57.04 | 122612.6 / 2.96 | 7450.7 | 37433.6 / 1.504 | 36738.2 (1.287) | 94.24 |
| `singbox_ebpf_packet_rewrite_direct` | 153.2 | 62.76 | 109.22 | 56.727 | 125342.2 / 2.97 | 7498.8 | 36313.6 / 1.526 | 41028.3 (1.199) | 95.93 |
| `singbox_tun_go_direct` | 182.2 | 61.77 | 85.45 | 56.581 | 113916.7 / 3.09 | 6109.1 | 40517.1 / 1.213 | 35023.2 (0.828) | 85.45 |
| `honk_vless_tls` | 93.2 | 47.92 | 67.2 | 19.903 | 81547.9 / 4.67 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 152.8 | 64.86 | 100.34 | 18.266 | 80964.2 / 3.9 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 127.9 | 62.72 | 99.0 | 18.077 | 76408.1 / 4.06 | - | - | - | - |
| `honk_ss_aead` | 104.2 | 45.65 | 59.54 | 18.336 | 78212.0 / 3.87 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 159.9 | 64.24 | 82.05 | 16.549 | 78661.7 / 3.88 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 132.6 | 61.13 | 79.7 | 16.019 | 73951.9 / 4.04 | - | - | - | - |
| `honk_snell_v6` | 112.4 | 46.91 | 60.48 | 14.832 | 53582.3 / 5.81 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 156.8 | 64.63 | 79.68 | 11.077 | 50617.2 / 6.4 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 123.5 | 62.0 | 76.37 | 10.889 | 51091.8 / 6.37 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +111.7% (honk better) | +74.7% (honk better) | -57.0% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +112.9% (honk better) | +70.9% (honk better) | -59.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +113.4% (honk better) | +88.0% (honk better) | -48.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +9.0% (honk better) | +0.7% (honk better) | -33.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +10.1% (honk better) | +6.7% (honk better) | -32.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +10.8% (honk better) | -0.6% (sing-box better) | -27.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +14.5% (honk better) | +5.8% (honk better) | -25.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +33.9% (honk better) | +5.9% (honk better) | -24.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +36.2% (honk better) | +4.9% (honk better) | -20.8% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 151
  bar [120.751, 57.04, 56.727, 56.581, 19.903, 18.266, 18.077, 18.336, 16.549, 16.019, 14.832, 11.077, 10.889]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 136
  bar [44.2, 102.88, 109.22, 85.45, 67.2, 100.34, 99.0, 59.54, 82.05, 79.7, 60.48, 79.68, 76.37]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 257009
  bar [214174.6, 122612.6, 125342.2, 113916.7, 81547.9, 80964.2, 76408.1, 78212.0, 78661.7, 73951.9, 53582.3, 50617.2, 51091.8]
```
