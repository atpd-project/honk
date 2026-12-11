# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.41 MiB` | **sing-box binary**: `84.13 MiB` (`sing-box version testing-ebpf-8fcca75`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 89.9 | 46.9 | 46.96 | 121.464 | 187521.3 / 2.86 | 27693.5 | 51635.4 / 0.96 | 54720.1 (0.893) | 36.85 |
| `singbox_ebpf_socket_assign_direct` | 146.5 | 63.53 | 103.01 | 61.944 | 119447.2 / 2.94 | 8734.3 | 38744.8 / 1.479 | 35694.0 (1.135) | 93.96 |
| `singbox_ebpf_packet_rewrite_direct` | 142.2 | 63.07 | 109.05 | 62.242 | 122619.9 / 2.87 | 7442.5 | 37478.4 / 1.536 | 38312.2 (1.086) | 105.2 |
| `singbox_tun_go_direct` | 208.5 | 61.75 | 86.87 | 60.908 | 111273.6 / 3.11 | 5890.4 | 41472.2 / 1.17 | 33867.2 (0.893) | 86.87 |
| `honk_vless_tls` | 111.7 | 39.31 | 52.65 | 20.629 | 83541.7 / 3.44 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 150.2 | 65.54 | 102.48 | 17.958 | 81514.2 / 3.6 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 143.2 | 62.16 | 100.38 | 17.835 | 77522.4 / 3.89 | - | - | - | - |
| `honk_vless_vision` | 105.3 | 52.06 | 58.18 | 19.92 | 78819.0 / 3.53 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 157.1 | 65.29 | 103.43 | 17.654 | 81331.9 / 3.63 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 144.1 | 62.44 | 101.45 | 17.368 | 77988.0 / 3.89 | - | - | - | - |
| `honk_ss_aead` | 93.5 | 47.46 | 48.21 | 22.567 | 85235.2 / 3.27 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 144.6 | 64.29 | 83.05 | 19.399 | 81838.5 / 3.64 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 113.5 | 61.32 | 78.89 | 19.084 | 78458.6 / 3.78 | - | - | - | - |
| `honk_snell_v6` | 77.0 | 49.59 | 51.67 | 19.875 | 57694.8 / 4.62 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 158.8 | 64.72 | 79.72 | 14.842 | 55989.6 / 5.5 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 140.8 | 62.28 | 77.23 | 14.49 | 53855.0 / 5.66 | - | - | - | - |
| `honk_hy2` | 94.5 | 50.42 | 50.43 | 1.839 | 77276.9 / 3.23 | - | - | - | - |
| `singbox_ebpf_hy2` | 144.6 | 68.7 | 106.51 | 2.504 | 72184.7 / 3.55 | - | - | - | - |
| `singbox_tun_go_hy2` | 126.7 | 65.16 | 97.64 | 3.636 | 69303.8 / 3.79 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +96.1% (honk better) | +57.0% (honk better) | -54.4% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +95.1% (honk better) | +52.9% (honk better) | -56.9% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +99.4% (honk better) | +68.5% (honk better) | -45.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +14.9% (honk better) | +2.5% (honk better) | -48.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +15.7% (honk better) | +7.8% (honk better) | -47.5% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +12.8% (honk better) | -3.1% (sing-box better) | -43.7% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +14.7% (honk better) | +1.1% (honk better) | -42.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +16.3% (honk better) | +4.2% (honk better) | -42.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +18.3% (honk better) | +8.6% (honk better) | -38.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +33.9% (honk better) | +3.0% (honk better) | -35.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +37.2% (honk better) | +7.1% (honk better) | -33.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | -26.6% (sing-box better) | +7.1% (honk better) | -52.7% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | -49.4% (sing-box better) | +11.5% (honk better) | -48.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 152
  bar [121.464, 61.944, 62.242, 60.908, 20.629, 17.958, 17.835, 19.92, 17.654, 17.368, 22.567, 19.399, 19.084, 19.875, 14.842, 14.49, 1.839, 2.504, 3.636]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 136
  bar [46.96, 103.01, 109.05, 86.87, 52.65, 102.48, 100.38, 58.18, 103.43, 101.45, 48.21, 83.05, 78.89, 51.67, 79.72, 77.23, 50.43, 106.51, 97.64]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 225025
  bar [187521.3, 119447.2, 122619.9, 111273.6, 83541.7, 81514.2, 77522.4, 78819.0, 81331.9, 77988.0, 85235.2, 81838.5, 78458.6, 57694.8, 55989.6, 53855.0, 77276.9, 72184.7, 69303.8]
```
