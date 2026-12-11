# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.85 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 102.1 | 47.6 | 47.61 | 132.812 | 189266.1 / 2.75 | 30593.6 | 58073.8 / 0.805 | 75271.8 (0.73) | 37.29 |
| `singbox_ebpf_socket_assign_direct` | 147.4 | 64.38 | 113.13 | 65.877 | 122257.1 / 2.82 | 8927.0 | 72198.1 / 0.988 | 37458.7 (1.039) | 103.21 |
| `singbox_ebpf_packet_rewrite_direct` | 132.7 | 63.5 | 120.62 | 67.004 | 126211.6 / 2.76 | 8349.0 | 76477.3 / 0.957 | 42005.3 (1.017) | 108.73 |
| `singbox_tun_go_direct` | 188.8 | 61.64 | 85.83 | 64.935 | 114469.7 / 2.99 | 6115.9 | 69430.6 / 1.145 | 36571.0 (0.768) | 85.83 |
| `meow_tproxy_direct` | 25.6 | 43.02 | 49.29 | 64.688 | 126969.8 / 2.41 | 18762.0 | 59117.9 / 0.883 | 83852.5 (0.485) | 49.29 |
| `meow_tun_system_direct` | 24.9 | 44.44 | 62.66 | 27.996 | 102642.1 / 2.84 | 4610.8 | 59518.2 / 0.867 | 70370.8 (0.921) | 62.66 |
| `honk_vless_tls` | 104.7 | 43.81 | 46.32 | 23.153 | 85302.2 / 3.31 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.1 | 66.01 | 113.84 | 19.423 | 84840.5 / 3.47 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 146.3 | 62.98 | 99.29 | 19.058 | 80201.8 / 3.71 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.4 | 44.79 | 53.46 | 20.912 | 85053.6 / 3.36 | - | - | - | - |
| `meow_tun_system_vless_tls` | 28.2 | 46.24 | 60.84 | 14.42 | 72982.3 / 3.24 | - | - | - | - |
| `honk_vless_vision` | 78.8 | 47.17 | 47.63 | 21.006 | 80278.8 / 3.47 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 149.2 | 66.81 | 114.61 | 18.634 | 83463.0 / 3.5 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 135.4 | 63.08 | 101.6 | 18.369 | 79422.8 / 3.71 | - | - | - | - |
| `meow_tproxy_vless_vision` | 29.0 | 44.78 | 55.33 | 20.097 | 84416.1 / 3.44 | - | - | - | - |
| `meow_tun_system_vless_vision` | 28.4 | 46.2 | 61.7 | 14.539 | 73476.9 / 3.24 | - | - | - | - |
| `honk_ss_aead` | 89.6 | 48.09 | 48.35 | 25.944 | 85139.3 / 3.25 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 146.5 | 65.28 | 87.34 | 20.192 | 84770.8 / 3.34 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 132.4 | 61.06 | 80.51 | 19.965 | 79976.3 / 3.67 | - | - | - | - |
| `meow_tproxy_ss_aead` | 24.7 | 43.21 | 65.24 | 22.685 | 88956.8 / 3.21 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.0 | 44.63 | 65.73 | 17.92 | 75791.5 / 3.12 | - | - | - | - |
| `honk_snell_v6` | 84.5 | 47.86 | 48.68 | 16.715 | 57450.6 / 4.65 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 131.8 | 65.5 | 86.77 | 15.548 | 57576.0 / 5.26 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 132.9 | 62.46 | 77.2 | 15.516 | 55448.3 / 5.46 | - | - | - | - |
| `meow_tproxy_snell_v6` | 24.2 | 43.51 | 63.54 | 14.246 | 57074.9 / 4.74 | - | - | - | - |
| `meow_tun_system_snell_v6` | 23.5 | 44.94 | 69.75 | 11.863 | 51934.6 / 4.62 | - | - | - | - |
| `honk_hy2` | 84.8 | 49.46 | 49.46 | 3.561 | 77453.1 / 3.22 | - | - | - | - |
| `singbox_ebpf_hy2` | 163.7 | 67.86 | 109.81 | 2.65 | 73943.4 / 3.5 | - | - | - | - |
| `singbox_tun_go_hy2` | 134.7 | 65.8 | 104.31 | 3.843 | 71088.2 / 3.67 | - | - | - | - |
| `meow_tproxy_hy2` | 25.7 | 44.18 | 56.55 | 2.921 | 69684.3 / 3.69 | - | - | - | - |
| `meow_tun_system_hy2` | 27.1 | 45.59 | 58.84 | 3.088 | 59619.0 / 4.03 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 132.81G / 189.3k / 47.6M | 65.88G / 122.3k / 113.1M | 64.94G / 114.5k / 85.8M | 64.69G / 127.0k / 49.3M | 28.00G / 102.6k / 62.7M |
| **VLESS+TLS** | 23.15G / 85.3k / 46.3M | 19.42G / 84.8k / 113.8M | 19.06G / 80.2k / 99.3M | 20.91G / 85.1k / 53.5M | 14.42G / 73.0k / 60.8M |
| **VLESS+Vision** | 21.01G / 80.3k / 47.6M | 18.63G / 83.5k / 114.6M | 18.37G / 79.4k / 101.6M | 20.10G / 84.4k / 55.3M | 14.54G / 73.5k / 61.7M |
| **SS AEAD** | 25.94G / 85.1k / 48.4M | 20.19G / 84.8k / 87.3M | 19.96G / 80.0k / 80.5M | 22.68G / 89.0k / 65.2M | 17.92G / 75.8k / 65.7M |
| **Snell v6** | 16.71G / 57.5k / 48.7M | 15.55G / 57.6k / 86.8M | 15.52G / 55.4k / 77.2M | 14.25G / 57.1k / 63.5M | 11.86G / 51.9k / 69.8M |
| **Hysteria2** | 3.56G / 77.5k / 49.5M | 2.65G / 73.9k / 109.8M | 3.84G / 71.1k / 104.3M | 2.92G / 69.7k / 56.5M | 3.09G / 59.6k / 58.8M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +101.6% (honk better) | +54.8% (honk better) | -57.9% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +98.2% (honk better) | +50.0% (honk better) | -60.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +104.5% (honk better) | +65.3% (honk better) | -44.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +19.2% (honk better) | +0.5% (honk better) | -59.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +21.5% (honk better) | +6.4% (honk better) | -53.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +12.7% (honk better) | -3.8% (sing-box better) | -58.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +14.4% (honk better) | +1.1% (honk better) | -53.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +28.5% (honk better) | +0.4% (honk better) | -44.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +29.9% (honk better) | +6.5% (honk better) | -39.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +7.5% (honk better) | -0.2% (sing-box better) | -43.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +7.7% (honk better) | +3.6% (honk better) | -36.9% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +34.4% (honk better) | +4.7% (honk better) | -55.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | -7.3% (sing-box better) | +9.0% (honk better) | -52.6% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +105.3% (honk better) | +49.1% (honk better) | -3.4% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +374.4% (honk better) | +84.4% (honk better) | -24.0% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +10.7% (honk better) | +0.3% (honk better) | -13.4% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +60.6% (honk better) | +16.9% (honk better) | -23.9% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +4.5% (honk better) | -4.9% (meow-rs better) | -13.9% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +44.5% (honk better) | +9.3% (honk better) | -22.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +14.4% (honk better) | -4.3% (meow-rs better) | -25.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +44.8% (honk better) | +12.3% (honk better) | -26.4% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +17.3% (honk better) | +0.7% (honk better) | -23.4% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +40.9% (honk better) | +10.6% (honk better) | -30.2% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +21.9% (honk better) | +11.1% (honk better) | -12.5% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +15.3% (honk better) | +29.9% (honk better) | -15.9% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 167
  bar [132.812, 65.877, 67.004, 64.935, 64.688, 27.996, 23.153, 19.423, 19.058, 20.912, 14.42, 21.006, 18.634, 18.369, 20.097, 14.539, 25.944, 20.192, 19.965, 22.685, 17.92, 16.715, 15.548, 15.516, 14.246, 11.863, 3.561, 2.65, 3.843, 2.921, 3.088]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 150
  bar [47.61, 113.13, 120.62, 85.83, 49.29, 62.66, 46.32, 113.84, 99.29, 53.46, 60.84, 47.63, 114.61, 101.6, 55.33, 61.7, 48.35, 87.34, 80.51, 65.24, 65.73, 48.68, 86.77, 77.2, 63.54, 69.75, 49.46, 109.81, 104.31, 56.55, 58.84]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 227119
  bar [189266.1, 122257.1, 126211.6, 114469.7, 126969.8, 102642.1, 85302.2, 84840.5, 80201.8, 85053.6, 72982.3, 80278.8, 83463.0, 79422.8, 84416.1, 73476.9, 85139.3, 84770.8, 79976.3, 88956.8, 75791.5, 57450.6, 57576.0, 55448.3, 57074.9, 51934.6, 77453.1, 73943.4, 71088.2, 69684.3, 59619.0]
```
