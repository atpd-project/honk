# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.57 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 98.8 | 39.84 | 42.7 | 125.103 | 188117.5 / 2.71 | 30770.1 | 57274.8 / 0.815 | 83972.8 (0.867) | 31.71 |
| `singbox_ebpf_socket_assign_direct` | 135.8 | 64.98 | 115.91 | 62.134 | 119465.7 / 2.86 | 8228.1 | 69875.8 / 1.059 | 36585.5 (1.082) | 105.2 |
| `singbox_ebpf_packet_rewrite_direct` | 146.3 | 63.68 | 119.83 | 65.762 | 124340.0 / 2.87 | 8778.6 | 75870.6 / 0.961 | 41236.8 (1.007) | 111.14 |
| `singbox_tun_go_direct` | 188.9 | 61.36 | 85.62 | 62.76 | 110563.0 / 3.05 | 6328.2 | 68175.1 / 1.165 | 36319.4 (0.784) | 85.62 |
| `meow_tproxy_direct` | 24.4 | 43.0 | 51.55 | 62.415 | 123116.1 / 2.44 | 18694.6 | 59144.2 / 0.921 | 82046.1 (0.511) | 51.55 |
| `meow_tun_system_direct` | 24.7 | 42.44 | 66.67 | 26.02 | 101784.3 / 2.72 | 4610.6 | 58643.0 / 0.895 | 69000.7 (0.95) | 66.67 |
| `honk_vless_tls` | 109.0 | 48.4 | 52.68 | 21.689 | 84015.8 / 3.5 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.0 | 66.16 | 105.36 | 19.045 | 82469.9 / 3.56 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 133.5 | 63.66 | 103.38 | 18.302 | 77878.8 / 3.84 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.9 | 44.78 | 57.42 | 18.953 | 80929.9 / 3.56 | - | - | - | - |
| `meow_tun_system_vless_tls` | 29.8 | 46.2 | 59.22 | 13.299 | 70155.6 / 3.4 | - | - | - | - |
| `honk_vless_vision` | 100.7 | 55.54 | 60.18 | 20.793 | 79367.5 / 3.47 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 162.7 | 66.73 | 112.78 | 18.256 | 81128.9 / 3.57 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 134.9 | 63.17 | 100.22 | 17.708 | 77146.8 / 3.83 | - | - | - | - |
| `meow_tproxy_vless_vision` | 29.4 | 44.78 | 57.2 | 18.242 | 82040.9 / 3.54 | - | - | - | - |
| `meow_tun_system_vless_vision` | 29.3 | 46.2 | 61.02 | 13.18 | 69037.5 / 3.48 | - | - | - | - |
| `honk_ss_aead` | 88.3 | 40.46 | 42.82 | 22.877 | 82661.1 / 3.34 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 150.3 | 65.8 | 87.84 | 19.533 | 82338.1 / 3.42 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 150.3 | 63.33 | 80.99 | 18.228 | 77601.0 / 3.77 | - | - | - | - |
| `meow_tproxy_ss_aead` | 25.1 | 43.21 | 65.51 | 21.139 | 84752.9 / 3.31 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.4 | 44.66 | 68.31 | 16.305 | 72878.9 / 3.21 | - | - | - | - |
| `honk_snell_v6` | 100.5 | 54.99 | 57.96 | 20.187 | 59963.0 / 4.41 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 136.0 | 66.01 | 87.12 | 14.848 | 55161.1 / 5.41 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 122.7 | 63.27 | 78.29 | 14.839 | 54271.3 / 5.6 | - | - | - | - |
| `meow_tproxy_snell_v6` | 24.2 | 43.51 | 61.34 | 14.083 | 56008.8 / 4.93 | - | - | - | - |
| `meow_tun_system_snell_v6` | 24.3 | 44.96 | 67.14 | 11.766 | 51156.0 / 4.67 | - | - | - | - |
| `honk_hy2` | 83.6 | 49.15 | 49.15 | 4.11 | 77537.9 / 3.28 | - | - | - | - |
| `singbox_ebpf_hy2` | 149.5 | 68.29 | 111.83 | 2.503 | 73547.9 / 3.49 | - | - | - | - |
| `singbox_tun_go_hy2` | 135.6 | 66.16 | 101.9 | 3.017 | 70571.9 / 3.72 | - | - | - | - |
| `meow_tproxy_hy2` | 26.2 | 44.18 | 57.71 | 2.969 | 68643.5 / 3.83 | - | - | - | - |
| `meow_tun_system_hy2` | 26.6 | 45.55 | 62.52 | 3.148 | 58722.9 / 4.09 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 125.10G / 188.1k / 42.7M | 62.13G / 119.5k / 115.9M | 62.76G / 110.6k / 85.6M | 62.41G / 123.1k / 51.5M | 26.02G / 101.8k / 66.7M |
| **VLESS+TLS** | 21.69G / 84.0k / 52.7M | 19.05G / 82.5k / 105.4M | 18.30G / 77.9k / 103.4M | 18.95G / 80.9k / 57.4M | 13.30G / 70.2k / 59.2M |
| **VLESS+Vision** | 20.79G / 79.4k / 60.2M | 18.26G / 81.1k / 112.8M | 17.71G / 77.1k / 100.2M | 18.24G / 82.0k / 57.2M | 13.18G / 69.0k / 61.0M |
| **SS AEAD** | 22.88G / 82.7k / 42.8M | 19.53G / 82.3k / 87.8M | 18.23G / 77.6k / 81.0M | 21.14G / 84.8k / 65.5M | 16.30G / 72.9k / 68.3M |
| **Snell v6** | 20.19G / 60.0k / 58.0M | 14.85G / 55.2k / 87.1M | 14.84G / 54.3k / 78.3M | 14.08G / 56.0k / 61.3M | 11.77G / 51.2k / 67.1M |
| **Hysteria2** | 4.11G / 77.5k / 49.1M | 2.50G / 73.5k / 111.8M | 3.02G / 70.6k / 101.9M | 2.97G / 68.6k / 57.7M | 3.15G / 58.7k / 62.5M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +101.3% (honk better) | +57.5% (honk better) | -63.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +90.2% (honk better) | +51.3% (honk better) | -64.4% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +99.3% (honk better) | +70.1% (honk better) | -50.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +13.9% (honk better) | +1.9% (honk better) | -50.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +18.5% (honk better) | +7.9% (honk better) | -49.0% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +13.9% (honk better) | -2.2% (sing-box better) | -46.6% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +17.4% (honk better) | +2.9% (honk better) | -40.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +17.1% (honk better) | +0.4% (honk better) | -51.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +25.5% (honk better) | +6.5% (honk better) | -47.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +36.0% (honk better) | +8.7% (honk better) | -33.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +36.0% (honk better) | +10.5% (honk better) | -26.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +64.2% (honk better) | +5.4% (honk better) | -56.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +36.2% (honk better) | +9.9% (honk better) | -51.8% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +100.4% (honk better) | +52.8% (honk better) | -17.2% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +380.8% (honk better) | +84.8% (honk better) | -36.0% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +14.4% (honk better) | +3.8% (honk better) | -8.3% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +63.1% (honk better) | +19.8% (honk better) | -11.0% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +14.0% (honk better) | -3.3% (meow-rs better) | +5.2% (meow-rs better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +57.8% (honk better) | +15.0% (honk better) | -1.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +8.2% (honk better) | -2.5% (meow-rs better) | -34.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +40.3% (honk better) | +13.4% (honk better) | -37.3% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +43.3% (honk better) | +7.1% (honk better) | -5.5% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +71.6% (honk better) | +17.2% (honk better) | -13.7% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +38.4% (honk better) | +13.0% (honk better) | -14.8% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +30.6% (honk better) | +32.0% (honk better) | -21.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 157
  bar [125.103, 62.134, 65.762, 62.76, 62.415, 26.02, 21.689, 19.045, 18.302, 18.953, 13.299, 20.793, 18.256, 17.708, 18.242, 13.18, 22.877, 19.533, 18.228, 21.139, 16.305, 20.187, 14.848, 14.839, 14.083, 11.766, 4.11, 2.503, 3.017, 2.969, 3.148]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 149
  bar [42.7, 115.91, 119.83, 85.62, 51.55, 66.67, 52.68, 105.36, 103.38, 57.42, 59.22, 60.18, 112.78, 100.22, 57.2, 61.02, 42.82, 87.84, 80.99, 65.51, 68.31, 57.96, 87.12, 78.29, 61.34, 67.14, 49.15, 111.83, 101.9, 57.71, 62.52]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 225741
  bar [188117.5, 119465.7, 124340.0, 110563.0, 123116.1, 101784.3, 84015.8, 82469.9, 77878.8, 80929.9, 70155.6, 79367.5, 81128.9, 77146.8, 82040.9, 69037.5, 82661.1, 82338.1, 77601.0, 84752.9, 72878.9, 59963.0, 55161.1, 54271.3, 56008.8, 51156.0, 77537.9, 73547.9, 70571.9, 68643.5, 58722.9]
```
