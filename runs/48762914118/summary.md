# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.46 MiB` | **sing-box binary**: `84.13 MiB` (`sing-box version testing-ebpf-8fcca75`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 85.3 | 45.89 | 46.15 | 134.0 | 189249.7 / 2.89 | 29917.2 | 57849.2 / 0.814 | 72946.7 (0.739) | 36.64 |
| `singbox_ebpf_socket_assign_direct` | 148.9 | 63.49 | 104.1 | 63.495 | 121482.0 / 2.87 | 8598.8 | 70898.2 / 1.073 | 36906.0 (1.074) | 93.38 |
| `singbox_ebpf_packet_rewrite_direct` | 133.8 | 63.21 | 112.11 | 65.615 | 124818.5 / 2.86 | 8589.9 | 75690.7 / 1.006 | 41149.3 (1.008) | 100.36 |
| `singbox_tun_go_direct` | 220.3 | 61.4 | 83.57 | 63.443 | 112650.4 / 2.98 | 5979.8 | 70165.3 / 1.177 | 35683.9 (0.838) | 83.57 |
| `honk_vless_tls` | 105.4 | 48.61 | 49.16 | 21.379 | 84664.6 / 3.4 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 151.6 | 66.15 | 103.98 | 18.21 | 80616.3 / 3.68 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 131.1 | 61.85 | 104.84 | 17.555 | 75780.3 / 3.98 | - | - | - | - |
| `honk_vless_vision` | 89.3 | 51.39 | 51.39 | 19.174 | 78831.3 / 3.52 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 141.4 | 65.0 | 103.7 | 17.953 | 82425.9 / 3.57 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 138.5 | 62.51 | 102.88 | 17.822 | 78942.8 / 3.77 | - | - | - | - |
| `honk_ss_aead` | 91.5 | 49.7 | 50.1 | 24.721 | 86348.3 / 3.26 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 134.9 | 64.92 | 84.12 | 19.635 | 82980.4 / 3.53 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 132.9 | 61.9 | 82.29 | 19.558 | 80138.6 / 3.59 | - | - | - | - |
| `honk_snell_v6` | 79.4 | 42.4 | 45.41 | 20.31 | 57949.1 / 4.61 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 150.8 | 65.28 | 80.16 | 14.972 | 56584.7 / 5.42 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 135.0 | 61.6 | 76.86 | 14.771 | 54281.3 / 5.58 | - | - | - | - |
| `honk_hy2` | 79.0 | 51.01 | 51.27 | 3.624 | 76863.3 / 3.28 | - | - | - | - |
| `singbox_ebpf_hy2` | 150.1 | 67.2 | 104.74 | 2.558 | 73362.2 / 3.48 | - | - | - | - |
| `singbox_tun_go_hy2` | 136.2 | 65.5 | 102.8 | 3.112 | 70061.9 / 3.78 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +111.0% (honk better) | +55.8% (honk better) | -55.7% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +104.2% (honk better) | +51.6% (honk better) | -58.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +111.2% (honk better) | +68.0% (honk better) | -44.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +17.4% (honk better) | +5.0% (honk better) | -52.7% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +21.8% (honk better) | +11.7% (honk better) | -53.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +6.8% (honk better) | -4.4% (sing-box better) | -50.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +7.6% (honk better) | -0.1% (sing-box better) | -50.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +25.9% (honk better) | +4.1% (honk better) | -40.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +26.4% (honk better) | +7.7% (honk better) | -39.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +35.7% (honk better) | +2.4% (honk better) | -43.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +37.5% (honk better) | +6.8% (honk better) | -40.9% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +41.7% (honk better) | +4.8% (honk better) | -51.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +16.5% (honk better) | +9.7% (honk better) | -50.1% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 168
  bar [134.0, 63.495, 65.615, 63.443, 21.379, 18.21, 17.555, 19.174, 17.953, 17.822, 24.721, 19.635, 19.558, 20.31, 14.972, 14.771, 3.624, 2.558, 3.112]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 140
  bar [46.15, 104.1, 112.11, 83.57, 49.16, 103.98, 104.84, 51.39, 103.7, 102.88, 50.1, 84.12, 82.29, 45.41, 80.16, 76.86, 51.27, 104.74, 102.8]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 227099
  bar [189249.7, 121482.0, 124818.5, 112650.4, 84664.6, 80616.3, 75780.3, 78831.3, 82425.9, 78942.8, 86348.3, 82980.4, 80138.6, 57949.1, 56584.7, 54281.3, 76863.3, 73362.2, 70061.9]
```
