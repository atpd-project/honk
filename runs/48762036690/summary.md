# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.41 MiB` | **sing-box binary**: `84.13 MiB` (`sing-box version testing-ebpf-8fcca75`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 108.7 | 46.58 | 46.68 | 124.267 | 189606.5 / 2.75 | 31198.2 | 51549.2 / 0.963 | 57097.1 (0.91) | 36.68 |
| `singbox_ebpf_socket_assign_direct` | 158.9 | 64.77 | 106.48 | 64.517 | 121738.8 / 2.85 | 8152.7 | 38564.4 / 1.45 | 35896.6 (1.121) | 96.47 |
| `singbox_ebpf_packet_rewrite_direct` | 139.0 | 63.08 | 108.96 | 64.64 | 125451.5 / 2.87 | 9248.6 | 38080.0 / 1.469 | 39883.8 (1.027) | 101.18 |
| `singbox_tun_go_direct` | 199.8 | 61.61 | 89.54 | 59.54 | 112800.1 / 3.07 | 5939.0 | 41645.9 / 1.161 | 34983.8 (0.85) | 89.54 |
| `honk_vless_tls` | 107.8 | 49.0 | 51.92 | 21.369 | 85443.5 / 3.37 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 156.8 | 65.75 | 103.21 | 18.44 | 83343.9 / 3.61 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 126.9 | 62.76 | 104.07 | 18.057 | 78894.5 / 3.78 | - | - | - | - |
| `honk_vless_vision` | 82.6 | 50.83 | 54.0 | 21.066 | 81259.2 / 3.44 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 143.4 | 65.11 | 102.43 | 18.042 | 82747.6 / 3.57 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 140.8 | 62.74 | 101.76 | 17.718 | 78794.7 / 3.81 | - | - | - | - |
| `honk_ss_aead` | 92.2 | 47.5 | 47.5 | 24.1 | 87072.6 / 3.19 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 156.0 | 65.07 | 83.57 | 19.281 | 84233.1 / 3.42 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 138.4 | 61.66 | 79.4 | 19.245 | 79514.3 / 3.67 | - | - | - | - |
| `honk_snell_v6` | 79.2 | 42.79 | 43.11 | 21.097 | 59004.6 / 4.55 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 140.1 | 65.07 | 80.26 | 14.969 | 56186.0 / 5.54 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 128.4 | 62.27 | 77.06 | 14.852 | 54444.2 / 5.67 | - | - | - | - |
| `honk_hy2` | 84.0 | 56.44 | 56.48 | 3.452 | 77693.2 / 3.34 | - | - | - | - |
| `singbox_ebpf_hy2` | 156.6 | 67.61 | 103.22 | 2.74 | 73217.1 / 3.5 | - | - | - | - |
| `singbox_tun_go_hy2` | 141.1 | 64.83 | 96.62 | 3.052 | 70129.9 / 3.75 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +92.6% (honk better) | +55.7% (honk better) | -56.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +92.2% (honk better) | +51.1% (honk better) | -57.2% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +108.7% (honk better) | +68.1% (honk better) | -47.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +15.9% (honk better) | +2.5% (honk better) | -49.7% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +18.3% (honk better) | +8.3% (honk better) | -50.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +16.8% (honk better) | -1.8% (sing-box better) | -47.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +18.9% (honk better) | +3.1% (honk better) | -46.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +25.0% (honk better) | +3.4% (honk better) | -43.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +25.2% (honk better) | +9.5% (honk better) | -40.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +40.9% (honk better) | +5.0% (honk better) | -46.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +42.0% (honk better) | +8.4% (honk better) | -44.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +26.0% (honk better) | +6.1% (honk better) | -45.3% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +13.1% (honk better) | +10.8% (honk better) | -41.5% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 156
  bar [124.267, 64.517, 64.64, 59.54, 21.369, 18.44, 18.057, 21.066, 18.042, 17.718, 24.1, 19.281, 19.245, 21.097, 14.969, 14.852, 3.452, 2.74, 3.052]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 136
  bar [46.68, 106.48, 108.96, 89.54, 51.92, 103.21, 104.07, 54.0, 102.43, 101.76, 47.5, 83.57, 79.4, 43.11, 80.26, 77.06, 56.48, 103.22, 96.62]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 227527
  bar [189606.5, 121738.8, 125451.5, 112800.1, 85443.5, 83343.9, 78894.5, 81259.2, 82747.6, 78794.7, 87072.6, 84233.1, 79514.3, 59004.6, 56186.0, 54444.2, 77693.2, 73217.1, 70129.9]
```
