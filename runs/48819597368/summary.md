# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.57 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 101.1 | 38.84 | 41.61 | 130.8 | 185452.5 / 2.83 | 30255.8 | 56847.7 / 0.816 | 72366.6 (0.743) | 34.88 |
| `singbox_ebpf_socket_assign_direct` | 140.2 | 65.4 | 115.26 | 63.309 | 120132.1 / 2.99 | 8211.0 | 70214.5 / 1.013 | 36685.9 (1.086) | 106.71 |
| `singbox_ebpf_packet_rewrite_direct` | 138.2 | 62.78 | 119.69 | 62.942 | 123203.6 / 2.93 | 7907.4 | 74982.6 / 0.997 | 41112.5 (1.015) | 108.9 |
| `singbox_tun_go_direct` | 192.6 | 62.11 | 83.47 | 62.237 | 111900.4 / 3.17 | 6580.6 | 69883.6 / 1.283 | 35498.3 (0.83) | 83.47 |
| `meow_tproxy_direct` | 26.4 | 43.01 | 50.45 | 60.868 | 122806.3 / 2.49 | 18370.3 | 58059.2 / 0.922 | 82620.5 (0.52) | 49.88 |
| `meow_tun_system_direct` | 25.1 | 44.44 | 64.69 | 26.271 | 102992.4 / 2.79 | 4609.0 | 59541.8 / 0.889 | 69445.5 (0.951) | 64.69 |
| `honk_vless_tls` | 104.6 | 54.57 | 54.86 | 22.814 | 85297.7 / 3.48 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.3 | 66.28 | 107.5 | 18.904 | 84462.8 / 3.46 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 134.0 | 62.65 | 102.41 | 18.92 | 79587.9 / 3.76 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.8 | 44.78 | 55.82 | 19.875 | 84169.7 / 3.49 | - | - | - | - |
| `meow_tun_system_vless_tls` | 28.7 | 46.21 | 61.22 | 14.422 | 72206.4 / 3.29 | - | - | - | - |
| `honk_vless_vision` | 91.0 | 55.48 | 55.97 | 20.344 | 79843.1 / 3.51 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 149.3 | 66.0 | 109.95 | 18.038 | 82559.8 / 3.53 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 134.4 | 62.92 | 99.2 | 17.442 | 78138.6 / 3.86 | - | - | - | - |
| `meow_tproxy_vless_vision` | 30.1 | 44.78 | 57.66 | 19.447 | 83140.1 / 3.43 | - | - | - | - |
| `meow_tun_system_vless_vision` | 28.5 | 46.22 | 62.43 | 13.397 | 71092.5 / 3.38 | - | - | - | - |
| `honk_ss_aead` | 87.0 | 54.39 | 54.39 | 23.32 | 83918.8 / 3.33 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 137.7 | 64.33 | 88.2 | 19.762 | 85000.7 / 3.36 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 148.1 | 61.98 | 79.91 | 18.958 | 78563.3 / 3.7 | - | - | - | - |
| `meow_tproxy_ss_aead` | 25.4 | 43.2 | 65.24 | 21.357 | 85872.2 / 3.3 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.4 | 44.67 | 68.93 | 16.64 | 73860.1 / 3.2 | - | - | - | - |
| `honk_snell_v6` | 87.4 | 46.3 | 50.73 | 20.553 | 61039.1 / 4.35 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 148.4 | 66.15 | 86.27 | 15.04 | 56754.2 / 5.31 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 147.3 | 62.84 | 77.95 | 14.904 | 54380.0 / 5.59 | - | - | - | - |
| `meow_tproxy_snell_v6` | 25.3 | 43.51 | 65.27 | 13.509 | 55582.9 / 4.9 | - | - | - | - |
| `meow_tun_system_snell_v6` | 24.4 | 44.94 | 68.74 | 11.539 | 51403.7 / 4.66 | - | - | - | - |
| `honk_hy2` | 85.3 | 41.13 | 44.55 | 3.345 | 78450.6 / 3.22 | - | - | - | - |
| `singbox_ebpf_hy2` | 149.4 | 67.86 | 110.34 | 2.303 | 74717.5 / 3.4 | - | - | - | - |
| `singbox_tun_go_hy2` | 133.8 | 65.49 | 99.65 | 3.306 | 70279.4 / 3.72 | - | - | - | - |
| `meow_tproxy_hy2` | 25.9 | 44.17 | 59.89 | 3.019 | 70527.1 / 3.66 | - | - | - | - |
| `meow_tun_system_hy2` | 26.3 | 45.56 | 62.91 | 3.048 | 60432.2 / 3.92 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 130.80G / 185.5k / 41.6M | 63.31G / 120.1k / 115.3M | 62.24G / 111.9k / 83.5M | 60.87G / 122.8k / 50.5M | 26.27G / 103.0k / 64.7M |
| **VLESS+TLS** | 22.81G / 85.3k / 54.9M | 18.90G / 84.5k / 107.5M | 18.92G / 79.6k / 102.4M | 19.88G / 84.2k / 55.8M | 14.42G / 72.2k / 61.2M |
| **VLESS+Vision** | 20.34G / 79.8k / 56.0M | 18.04G / 82.6k / 110.0M | 17.44G / 78.1k / 99.2M | 19.45G / 83.1k / 57.7M | 13.40G / 71.1k / 62.4M |
| **SS AEAD** | 23.32G / 83.9k / 54.4M | 19.76G / 85.0k / 88.2M | 18.96G / 78.6k / 79.9M | 21.36G / 85.9k / 65.2M | 16.64G / 73.9k / 68.9M |
| **Snell v6** | 20.55G / 61.0k / 50.7M | 15.04G / 56.8k / 86.3M | 14.90G / 54.4k / 78.0M | 13.51G / 55.6k / 65.3M | 11.54G / 51.4k / 68.7M |
| **Hysteria2** | 3.35G / 78.5k / 44.5M | 2.30G / 74.7k / 110.3M | 3.31G / 70.3k / 99.7M | 3.02G / 70.5k / 59.9M | 3.05G / 60.4k / 62.9M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +106.6% (honk better) | +54.4% (honk better) | -63.9% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +107.8% (honk better) | +50.5% (honk better) | -65.2% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +110.2% (honk better) | +65.7% (honk better) | -50.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +20.7% (honk better) | +1.0% (honk better) | -49.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +20.6% (honk better) | +7.2% (honk better) | -46.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +12.8% (honk better) | -3.3% (sing-box better) | -49.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +16.6% (honk better) | +2.2% (honk better) | -43.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +18.0% (honk better) | -1.3% (sing-box better) | -38.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +23.0% (honk better) | +6.8% (honk better) | -31.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +36.7% (honk better) | +7.5% (honk better) | -41.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +37.9% (honk better) | +12.2% (honk better) | -34.9% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +45.2% (honk better) | +5.0% (honk better) | -59.6% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +1.2% (honk better) | +11.6% (honk better) | -55.3% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +114.9% (honk better) | +51.0% (honk better) | -17.5% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +397.9% (honk better) | +80.1% (honk better) | -35.7% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +14.8% (honk better) | +1.3% (honk better) | -1.7% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +58.2% (honk better) | +18.1% (honk better) | -10.4% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +4.6% (honk better) | -4.0% (meow-rs better) | -2.9% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +51.9% (honk better) | +12.3% (honk better) | -10.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +9.2% (honk better) | -2.3% (meow-rs better) | -16.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +40.1% (honk better) | +13.6% (honk better) | -21.1% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +52.1% (honk better) | +9.8% (honk better) | -22.3% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +78.1% (honk better) | +18.7% (honk better) | -26.2% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +10.8% (honk better) | +11.2% (honk better) | -25.6% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +9.7% (honk better) | +29.8% (honk better) | -29.2% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 164
  bar [130.8, 63.309, 62.942, 62.237, 60.868, 26.271, 22.814, 18.904, 18.92, 19.875, 14.422, 20.344, 18.038, 17.442, 19.447, 13.397, 23.32, 19.762, 18.958, 21.357, 16.64, 20.553, 15.04, 14.904, 13.509, 11.539, 3.345, 2.303, 3.306, 3.019, 3.048]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 149
  bar [41.61, 115.26, 119.69, 83.47, 50.45, 64.69, 54.86, 107.5, 102.41, 55.82, 61.22, 55.97, 109.95, 99.2, 57.66, 62.43, 54.39, 88.2, 79.91, 65.24, 68.93, 50.73, 86.27, 77.95, 65.27, 68.74, 44.55, 110.34, 99.65, 59.89, 62.91]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 222543
  bar [185452.5, 120132.1, 123203.6, 111900.4, 122806.3, 102992.4, 85297.7, 84462.8, 79587.9, 84169.7, 72206.4, 79843.1, 82559.8, 78138.6, 83140.1, 71092.5, 83918.8, 85000.7, 78563.3, 85872.2, 73860.1, 61039.1, 56754.2, 54380.0, 55582.9, 51403.7, 78450.6, 74717.5, 70279.4, 70527.1, 60432.2]
```
