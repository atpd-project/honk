# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.53 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 101.1 | 42.53 | 44.59 | 124.233 | 217686.8 / 2.31 | 25746.6 | 53075.3 / 0.918 | 50321.7 (0.936) | 35.57 |
| `singbox_ebpf_socket_assign_direct` | 153.1 | 64.4 | 105.06 | 64.218 | 129075.0 / 2.77 | 7268.4 | 37979.1 / 1.483 | 38235.0 (1.198) | 95.32 |
| `singbox_ebpf_packet_rewrite_direct` | 153.7 | 64.18 | 110.4 | 64.533 | 130717.8 / 2.74 | 8596.9 | 37994.5 / 1.444 | 42510.7 (1.128) | 99.41 |
| `singbox_tun_go_direct` | 182.8 | 62.14 | 86.62 | 61.817 | 118663.6 / 2.98 | 6071.9 | 42314.8 / 1.153 | 35608.4 (0.797) | 86.62 |
| `honk_vless_tls` | 107.3 | 46.4 | 59.41 | 19.564 | 82423.6 / 3.68 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 155.1 | 65.03 | 100.08 | 17.735 | 81152.7 / 3.92 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 115.3 | 62.64 | 102.53 | 17.029 | 76612.9 / 4.11 | - | - | - | - |
| `honk_ss_aead` | 102.3 | 43.7 | 51.3 | 19.776 | 81406.7 / 3.59 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 155.2 | 65.18 | 82.22 | 17.381 | 81331.8 / 3.74 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 125.5 | 61.26 | 78.48 | 17.284 | 76713.3 / 3.95 | - | - | - | - |
| `honk_snell_v6` | 90.2 | 45.48 | 53.03 | 15.477 | 54712.5 / 5.46 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 151.0 | 64.98 | 79.37 | 11.287 | 53825.4 / 6.01 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 138.7 | 61.65 | 77.63 | 11.287 | 51588.0 / 6.34 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +93.5% (honk better) | +68.7% (honk better) | -57.6% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +92.5% (honk better) | +66.5% (honk better) | -59.6% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +101.0% (honk better) | +83.4% (honk better) | -48.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +10.3% (honk better) | +1.6% (honk better) | -40.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.9% (honk better) | +7.6% (honk better) | -42.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +13.8% (honk better) | +0.1% (honk better) | -37.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +14.4% (honk better) | +6.1% (honk better) | -34.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +37.1% (honk better) | +1.6% (honk better) | -33.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +37.1% (honk better) | +6.1% (honk better) | -31.7% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 156
  bar [124.233, 64.218, 64.533, 61.817, 19.564, 17.735, 17.029, 19.776, 17.381, 17.284, 15.477, 11.287, 11.287]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 138
  bar [44.59, 105.06, 110.4, 86.62, 59.41, 100.08, 102.53, 51.3, 82.22, 78.48, 53.03, 79.37, 77.63]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 261224
  bar [217686.8, 129075.0, 130717.8, 118663.6, 82423.6, 81152.7, 76612.9, 81406.7, 81331.8, 76713.3, 54712.5, 53825.4, 51588.0]
```
