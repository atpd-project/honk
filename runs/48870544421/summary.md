# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `23.64 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 84.5 | 38.51 | 40.62 | 131.552 | 184307.7 / 2.85 | 27279.8 | 57320.6 / 0.816 | 76414.2 (0.793) | 34.62 |
| `singbox_ebpf_socket_assign_direct` | 151.9 | 64.36 | 117.32 | 62.341 | 120891.1 / 2.88 | 8578.7 | 70552.1 / 1.014 | 37078.8 (1.125) | 106.05 |
| `singbox_ebpf_packet_rewrite_direct` | 147.5 | 63.33 | 116.81 | 66.974 | 126042.2 / 2.81 | 8411.1 | 76056.0 / 0.973 | 41226.8 (1.012) | 107.03 |
| `singbox_tun_go_direct` | 207.0 | 62.68 | 85.26 | 63.186 | 113154.9 / 3.06 | 6213.6 | 70146.2 / 1.148 | 35792.1 (0.823) | 85.26 |
| `meow_tproxy_direct` | 26.1 | 43.0 | 50.24 | 61.64 | 123894.0 / 2.44 | 17962.7 | 58904.3 / 0.93 | 82864.5 (0.468) | 50.24 |
| `meow_tun_system_direct` | 24.9 | 44.48 | 65.74 | 26.259 | 102666.9 / 2.78 | 4609.7 | 58976.6 / 0.914 | 69426.7 (0.927) | 65.31 |
| `honk_vless_tls` | 111.4 | 40.95 | 53.13 | 21.584 | 84061.8 / 3.46 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 156.0 | 66.14 | 103.63 | 19.07 | 84024.5 / 3.47 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 134.9 | 62.39 | 101.07 | 18.448 | 79224.6 / 3.71 | - | - | - | - |
| `meow_tproxy_vless_tls` | 29.4 | 44.78 | 53.86 | 18.444 | 83095.6 / 3.41 | - | - | - | - |
| `meow_tun_system_vless_tls` | 29.4 | 46.21 | 59.21 | 13.689 | 71578.4 / 3.3 | - | - | - | - |
| `honk_vless_vision` | 80.2 | 46.76 | 46.83 | 20.307 | 79551.1 / 3.49 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 151.8 | 66.53 | 109.09 | 18.149 | 82371.4 / 3.51 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 139.0 | 62.97 | 99.29 | 17.799 | 78082.6 / 3.8 | - | - | - | - |
| `meow_tproxy_vless_vision` | 29.2 | 44.78 | 57.83 | 20.042 | 84531.1 / 3.32 | - | - | - | - |
| `meow_tun_system_vless_vision` | 28.7 | 46.21 | 61.46 | 14.659 | 71795.7 / 3.34 | - | - | - | - |
| `honk_ss_aead` | 99.4 | 46.01 | 46.32 | 25.088 | 86086.1 / 3.23 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 161.7 | 64.82 | 88.07 | 20.198 | 84907.6 / 3.37 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 118.8 | 61.17 | 80.12 | 19.137 | 79307.4 / 3.62 | - | - | - | - |
| `meow_tproxy_ss_aead` | 24.6 | 43.2 | 64.8 | 22.305 | 87011.0 / 3.29 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.8 | 44.62 | 66.84 | 17.795 | 75449.9 / 3.11 | - | - | - | - |
| `honk_snell_v6` | 87.5 | 47.37 | 47.53 | 16.099 | 56729.5 / 4.62 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 149.1 | 65.54 | 86.18 | 15.231 | 56584.4 / 5.27 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 120.7 | 62.39 | 77.59 | 14.789 | 54061.5 / 5.67 | - | - | - | - |
| `meow_tproxy_snell_v6` | 26.0 | 43.51 | 63.42 | 13.464 | 56101.8 / 4.96 | - | - | - | - |
| `meow_tun_system_snell_v6` | 24.9 | 44.95 | 68.81 | 11.235 | 51732.6 / 4.65 | - | - | - | - |
| `honk_hy2` | 85.7 | 47.58 | 47.58 | 3.537 | 76484.7 / 3.27 | - | - | - | - |
| `singbox_ebpf_hy2` | 152.5 | 68.84 | 114.98 | 2.768 | 72920.9 / 3.54 | - | - | - | - |
| `singbox_tun_go_hy2` | 141.3 | 65.12 | 99.39 | 2.815 | 69680.6 / 3.76 | - | - | - | - |
| `meow_tproxy_hy2` | 27.5 | 44.14 | 57.62 | 2.947 | 68769.0 / 3.81 | - | - | - | - |
| `meow_tun_system_hy2` | 25.8 | 45.55 | 61.3 | 3.069 | 59281.8 / 4.06 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 131.55G / 184.3k / 40.6M | 62.34G / 120.9k / 117.3M | 63.19G / 113.2k / 85.3M | 61.64G / 123.9k / 50.2M | 26.26G / 102.7k / 65.7M |
| **VLESS+TLS** | 21.58G / 84.1k / 53.1M | 19.07G / 84.0k / 103.6M | 18.45G / 79.2k / 101.1M | 18.44G / 83.1k / 53.9M | 13.69G / 71.6k / 59.2M |
| **VLESS+Vision** | 20.31G / 79.6k / 46.8M | 18.15G / 82.4k / 109.1M | 17.80G / 78.1k / 99.3M | 20.04G / 84.5k / 57.8M | 14.66G / 71.8k / 61.5M |
| **SS AEAD** | 25.09G / 86.1k / 46.3M | 20.20G / 84.9k / 88.1M | 19.14G / 79.3k / 80.1M | 22.30G / 87.0k / 64.8M | 17.80G / 75.4k / 66.8M |
| **Snell v6** | 16.10G / 56.7k / 47.5M | 15.23G / 56.6k / 86.2M | 14.79G / 54.1k / 77.6M | 13.46G / 56.1k / 63.4M | 11.23G / 51.7k / 68.8M |
| **Hysteria2** | 3.54G / 76.5k / 47.6M | 2.77G / 72.9k / 115.0M | 2.81G / 69.7k / 99.4M | 2.95G / 68.8k / 57.6M | 3.07G / 59.3k / 61.3M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +111.0% (honk better) | +52.5% (honk better) | -65.4% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +96.4% (honk better) | +46.2% (honk better) | -65.2% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +108.2% (honk better) | +62.9% (honk better) | -52.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +13.2% (honk better) | +0.0% (honk better) | -48.7% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +17.0% (honk better) | +6.1% (honk better) | -47.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +11.9% (honk better) | -3.4% (sing-box better) | -57.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +14.1% (honk better) | +1.9% (honk better) | -52.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +24.2% (honk better) | +1.4% (honk better) | -47.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +31.1% (honk better) | +8.5% (honk better) | -42.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +5.7% (honk better) | +0.3% (honk better) | -44.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +8.9% (honk better) | +4.9% (honk better) | -38.7% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +27.8% (honk better) | +4.9% (honk better) | -58.6% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +25.6% (honk better) | +9.8% (honk better) | -52.1% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +113.4% (honk better) | +48.8% (honk better) | -19.1% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +401.0% (honk better) | +79.5% (honk better) | -38.2% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +17.0% (honk better) | +1.2% (honk better) | -1.4% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +57.7% (honk better) | +17.4% (honk better) | -10.3% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +1.3% (honk better) | -5.9% (meow-rs better) | -19.0% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +38.5% (honk better) | +10.8% (honk better) | -23.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +12.5% (honk better) | -1.1% (meow-rs better) | -28.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +41.0% (honk better) | +14.1% (honk better) | -30.7% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +19.6% (honk better) | +1.1% (honk better) | -25.1% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +43.3% (honk better) | +9.7% (honk better) | -30.9% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +20.0% (honk better) | +11.2% (honk better) | -17.4% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +15.2% (honk better) | +29.0% (honk better) | -22.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 165
  bar [131.552, 62.341, 66.974, 63.186, 61.64, 26.259, 21.584, 19.07, 18.448, 18.444, 13.689, 20.307, 18.149, 17.799, 20.042, 14.659, 25.088, 20.198, 19.137, 22.305, 17.795, 16.099, 15.231, 14.789, 13.464, 11.235, 3.537, 2.768, 2.815, 2.947, 3.069]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 146
  bar [40.62, 117.32, 116.81, 85.26, 50.24, 65.74, 53.13, 103.63, 101.07, 53.86, 59.21, 46.83, 109.09, 99.29, 57.83, 61.46, 46.32, 88.07, 80.12, 64.8, 66.84, 47.53, 86.18, 77.59, 63.42, 68.81, 47.58, 114.98, 99.39, 57.62, 61.3]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 221169
  bar [184307.7, 120891.1, 126042.2, 113154.9, 123894.0, 102666.9, 84061.8, 84024.5, 79224.6, 83095.6, 71578.4, 79551.1, 82371.4, 78082.6, 84531.1, 71795.7, 86086.1, 84907.6, 79307.4, 87011.0, 75449.9, 56729.5, 56584.4, 54061.5, 56101.8, 51732.6, 76484.7, 72920.9, 69680.6, 68769.0, 59281.8]
```
