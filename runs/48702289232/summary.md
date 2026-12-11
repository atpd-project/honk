# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.38 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 89.8 | 40.28 | 42.41 | 119.29 | 215270.0 / 2.85 | 23118.8 | 51632.3 / 0.956 | 49353.0 (0.995) | 37.02 |
| `singbox_ebpf_socket_assign_direct` | 143.3 | 63.55 | 103.77 | 62.834 | 126868.1 / 2.82 | 8472.4 | 38375.3 / 1.478 | 38053.6 (1.283) | 97.66 |
| `singbox_ebpf_packet_rewrite_direct` | 140.8 | 62.67 | 107.68 | 64.38 | 130073.3 / 2.82 | 8341.0 | 38059.3 / 1.488 | 43213.8 (1.137) | 100.95 |
| `singbox_tun_go_direct` | 200.5 | 60.62 | 85.57 | 59.548 | 116636.4 / 3.0 | 5785.2 | 41581.2 / 1.16 | 34813.9 (0.858) | 85.57 |
| `honk_vless_tls` | 125.2 | 50.34 | 55.86 | 18.093 | 87281.7 / 3.84 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 156.2 | 65.96 | 105.21 | 16.145 | 85452.4 / 3.61 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 142.8 | 61.8 | 99.3 | 15.719 | 80740.2 / 3.83 | - | - | - | - |
| `honk_ss_aead` | 95.2 | 55.35 | 57.63 | 19.627 | 87573.3 / 3.34 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 160.6 | 64.8 | 82.81 | 17.513 | 85569.8 / 3.42 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 127.1 | 61.79 | 79.47 | 17.248 | 81578.6 / 3.72 | - | - | - | - |
| `honk_snell_v6` | 93.7 | 57.25 | 60.39 | 18.285 | 57748.6 / 4.93 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 159.0 | 65.0 | 79.82 | 13.41 | 57200.6 / 5.44 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 144.8 | 62.0 | 76.43 | 13.111 | 54700.4 / 5.53 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +89.8% (honk better) | +69.7% (honk better) | -59.1% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +85.3% (honk better) | +65.5% (honk better) | -60.6% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +100.3% (honk better) | +84.6% (honk better) | -50.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +12.1% (honk better) | +2.1% (honk better) | -46.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +15.1% (honk better) | +8.1% (honk better) | -43.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +12.1% (honk better) | +2.3% (honk better) | -30.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +13.8% (honk better) | +7.3% (honk better) | -27.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +36.4% (honk better) | +1.0% (honk better) | -24.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +39.5% (honk better) | +5.6% (honk better) | -21.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 150
  bar [119.29, 62.834, 64.38, 59.548, 18.093, 16.145, 15.719, 19.627, 17.513, 17.248, 18.285, 13.41, 13.111]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 134
  bar [42.41, 103.77, 107.68, 85.57, 55.86, 105.21, 99.3, 57.63, 82.81, 79.47, 60.39, 79.82, 76.43]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 258324
  bar [215270.0, 126868.1, 130073.3, 116636.4, 87281.7, 85452.4, 80740.2, 87573.3, 85569.8, 81578.6, 57748.6, 57200.6, 54700.4]
```
