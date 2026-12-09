# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.52 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 107.5 | 42.4 | 44.33 | 122.92 | 219660.9 / 2.71 | 31482.4 | 52427.9 / 0.933 | 52871.2 (0.962) | 39.6 |
| `singbox_ebpf_socket_assign_direct` | 139.6 | 63.48 | 104.27 | 64.092 | 129631.7 / 2.74 | 8927.9 | 38319.9 / 1.445 | 39000.9 (1.201) | 98.8 |
| `singbox_ebpf_packet_rewrite_direct` | 139.3 | 62.82 | 107.95 | 64.494 | 131464.2 / 2.84 | 7997.4 | 37595.2 / 1.465 | 43143.0 (1.157) | 96.94 |
| `singbox_tun_go_direct` | 198.0 | 60.54 | 86.25 | 62.852 | 119443.5 / 2.96 | 5990.8 | 42347.8 / 1.144 | 35884.0 (0.79) | 86.25 |
| `honk_vless_tls` | 131.3 | 46.4 | 58.49 | 18.619 | 81328.8 / 3.75 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 152.6 | 64.49 | 103.39 | 18.752 | 82700.6 / 3.89 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 138.4 | 62.18 | 101.98 | 18.128 | 78282.2 / 3.99 | - | - | - | - |
| `honk_ss_aead` | 94.3 | 45.16 | 53.78 | 20.684 | 81674.0 / 3.56 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 151.1 | 65.04 | 82.89 | 17.942 | 82201.0 / 3.71 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 123.9 | 61.57 | 79.37 | 17.781 | 77437.1 / 3.97 | - | - | - | - |
| `honk_snell_v6` | 88.3 | 46.24 | 53.29 | 16.011 | 55016.7 / 5.36 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 153.7 | 65.33 | 80.75 | 11.558 | 54302.5 / 6.03 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 126.8 | 62.56 | 77.6 | 11.842 | 53028.2 / 6.14 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +91.8% (honk better) | +69.4% (honk better) | -57.5% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +90.6% (honk better) | +67.1% (honk better) | -58.9% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +95.6% (honk better) | +83.9% (honk better) | -48.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | -0.7% (sing-box better) | -1.7% (sing-box better) | -43.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +2.7% (honk better) | +3.9% (honk better) | -42.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +15.3% (honk better) | -0.6% (sing-box better) | -35.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +16.3% (honk better) | +5.5% (honk better) | -32.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +38.5% (honk better) | +1.3% (honk better) | -34.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +35.2% (honk better) | +3.7% (honk better) | -31.3% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 154
  bar [122.92, 64.092, 64.494, 62.852, 18.619, 18.752, 18.128, 20.684, 17.942, 17.781, 16.011, 11.558, 11.842]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 134
  bar [44.33, 104.27, 107.95, 86.25, 58.49, 103.39, 101.98, 53.78, 82.89, 79.37, 53.29, 80.75, 77.6]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 263593
  bar [219660.9, 129631.7, 131464.2, 119443.5, 81328.8, 82700.6, 78282.2, 81674.0, 82201.0, 77437.1, 55016.7, 54302.5, 53028.2]
```
