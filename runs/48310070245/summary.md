# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `27.44 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 114.0 | 41.66 | 42.44 | 123.661 | 213625.7 / 2.87 | 27504.2 | 52115.7 / 0.947 | 53342.4 (0.939) | 34.67 |
| `singbox_ebpf_socket_assign_direct` | 158.3 | 64.26 | 102.53 | 61.952 | 127115.8 / 2.85 | 8083.8 | 39471.4 / 1.466 | 38181.9 (1.299) | 95.66 |
| `singbox_ebpf_packet_rewrite_direct` | 156.5 | 61.58 | 107.42 | 62.964 | 131089.5 / 2.74 | 8462.0 | 38368.7 / 1.466 | 42637.3 (1.147) | 96.21 |
| `singbox_tun_go_direct` | 191.2 | 61.86 | 85.78 | 60.456 | 118511.1 / 2.97 | 6158.1 | 42962.6 / 1.127 | 35279.8 (0.837) | 85.78 |
| `honk_vless_tls` | 108.6 | 44.9 | 56.91 | 20.302 | 88564.9 / 3.23 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 156.8 | 63.98 | 103.8 | 18.495 | 87541.7 / 3.45 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 129.9 | 62.53 | 100.87 | 17.675 | 81828.5 / 3.76 | - | - | - | - |
| `honk_ss_aead` | 94.6 | 42.95 | 50.99 | 22.74 | 87555.4 / 3.17 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 146.0 | 63.72 | 82.09 | 19.538 | 87279.3 / 3.39 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 143.7 | 62.1 | 80.24 | 18.832 | 81733.9 / 3.64 | - | - | - | - |
| `honk_snell_v6` | 98.3 | 42.98 | 50.41 | 15.808 | 58047.1 / 4.64 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 161.2 | 65.87 | 80.52 | 14.383 | 56610.5 / 5.46 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 135.3 | 61.7 | 76.23 | 13.964 | 54542.5 / 5.67 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +99.6% (honk better) | +68.1% (honk better) | -58.6% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +96.4% (honk better) | +63.0% (honk better) | -60.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +104.5% (honk better) | +80.3% (honk better) | -50.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +9.8% (honk better) | +1.2% (honk better) | -45.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.9% (honk better) | +8.2% (honk better) | -43.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +16.4% (honk better) | +0.3% (honk better) | -37.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +20.8% (honk better) | +7.1% (honk better) | -36.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +9.9% (honk better) | +2.5% (honk better) | -37.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +13.2% (honk better) | +6.4% (honk better) | -33.9% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 155
  bar [123.661, 61.952, 62.964, 60.456, 20.302, 18.495, 17.675, 22.74, 19.538, 18.832, 15.808, 14.383, 13.964]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 134
  bar [42.44, 102.53, 107.42, 85.78, 56.91, 103.8, 100.87, 50.99, 82.09, 80.24, 50.41, 80.52, 76.23]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 256350
  bar [213625.7, 127115.8, 131089.5, 118511.1, 88564.9, 87541.7, 81828.5, 87555.4, 87279.3, 81733.9, 58047.1, 56610.5, 54542.5]
```
