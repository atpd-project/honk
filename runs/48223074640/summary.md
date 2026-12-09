# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.45 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 96.9 | 42.46 | 44.51 | 124.089 | 214896.1 / 2.85 | 25906.6 | 51757.0 / 0.954 | 50417.7 (0.962) | 39.53 |
| `singbox_ebpf_socket_assign_direct` | 157.1 | 63.51 | 102.06 | 62.013 | 126460.1 / 2.85 | 7214.8 | 38450.4 / 1.499 | 38179.9 (1.219) | 95.58 |
| `singbox_ebpf_packet_rewrite_direct` | 142.6 | 62.83 | 107.91 | 63.045 | 130333.9 / 2.8 | 8098.8 | 38085.8 / 1.477 | 42650.3 (1.157) | 101.24 |
| `singbox_tun_go_direct` | 185.1 | 61.31 | 89.57 | 62.413 | 118921.3 / 2.91 | 5905.5 | 42518.4 / 1.152 | 35149.6 (0.82) | 89.57 |
| `honk_vless_tls` | 100.4 | 46.61 | 55.53 | 19.12 | 77528.0 / 3.84 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 144.0 | 65.59 | 103.9 | 17.82 | 80206.1 / 3.96 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 130.0 | 62.34 | 102.94 | 17.034 | 76713.6 / 4.09 | - | - | - | - |
| `honk_ss_aead` | 108.4 | 44.95 | 53.41 | 19.497 | 81132.1 / 3.56 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 153.7 | 64.33 | 82.63 | 17.402 | 80257.9 / 3.8 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 139.8 | 61.46 | 79.96 | 16.803 | 75581.8 / 4.0 | - | - | - | - |
| `honk_snell_v6` | 100.8 | 46.46 | 53.62 | 14.828 | 53729.7 / 5.55 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 142.5 | 64.82 | 80.21 | 11.284 | 53404.1 / 6.13 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 130.2 | 62.38 | 78.15 | 11.017 | 51791.5 / 6.33 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +100.1% (honk better) | +69.9% (honk better) | -56.4% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +96.8% (honk better) | +64.9% (honk better) | -58.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +98.8% (honk better) | +80.7% (honk better) | -50.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +7.3% (honk better) | -3.3% (sing-box better) | -46.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +12.2% (honk better) | +1.1% (honk better) | -46.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +12.0% (honk better) | +1.1% (honk better) | -35.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +16.0% (honk better) | +7.3% (honk better) | -33.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +31.4% (honk better) | +0.6% (honk better) | -33.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +34.6% (honk better) | +3.7% (honk better) | -31.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 156
  bar [124.089, 62.013, 63.045, 62.413, 19.12, 17.82, 17.034, 19.497, 17.402, 16.803, 14.828, 11.284, 11.017]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 134
  bar [44.51, 102.06, 107.91, 89.57, 55.53, 103.9, 102.94, 53.41, 82.63, 79.96, 53.62, 80.21, 78.15]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 257875
  bar [214896.1, 126460.1, 130333.9, 118921.3, 77528.0, 80206.1, 76713.6, 81132.1, 80257.9, 75581.8, 53729.7, 53404.1, 51791.5]
```
