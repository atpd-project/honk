# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.27 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 86.4 | 39.25 | 42.32 | 134.014 | 191821.5 / 2.75 | 29250.5 | 58841.2 / 0.79 | 79436.8 (0.682) | 31.39 |
| `singbox_ebpf_socket_assign_direct` | 145.7 | 65.2 | 118.25 | 68.046 | 125209.4 / 2.78 | 9271.1 | 74047.6 / 0.969 | 37959.2 (1.048) | 106.21 |
| `singbox_ebpf_packet_rewrite_direct` | 133.1 | 63.48 | 118.89 | 68.642 | 127545.0 / 2.87 | 9046.0 | 77824.8 / 0.913 | 41771.5 (1.012) | 109.27 |
| `singbox_tun_go_direct` | 216.1 | 61.47 | 84.5 | 65.687 | 115619.9 / 2.91 | 6113.6 | 70621.8 / 1.151 | 36616.3 (0.78) | 84.5 |
| `meow_tproxy_direct` | 24.9 | 43.02 | 49.75 | 64.761 | 127932.7 / 2.37 | 18991.5 | 60369.7 / 0.897 | 84990.3 (0.463) | 48.54 |
| `meow_tun_system_direct` | 24.7 | 44.46 | 65.98 | 28.88 | 103960.1 / 2.75 | 4609.8 | 60456.9 / 0.901 | 71005.5 (0.893) | 65.98 |
| `honk_vless_tls` | 108.7 | 47.01 | 48.63 | 23.149 | 86822.8 / 3.37 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 147.3 | 66.06 | 108.0 | 19.615 | 85557.3 / 3.45 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 147.2 | 63.07 | 100.54 | 19.414 | 81070.1 / 3.67 | - | - | - | - |
| `meow_tproxy_vless_tls` | 27.8 | 44.78 | 55.99 | 20.958 | 86113.4 / 3.35 | - | - | - | - |
| `meow_tun_system_vless_tls` | 28.0 | 46.19 | 61.48 | 15.115 | 73932.5 / 3.24 | - | - | - | - |
| `honk_vless_vision` | 87.6 | 48.51 | 53.02 | 21.54 | 82145.2 / 3.45 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 148.2 | 66.94 | 112.24 | 19.257 | 85543.2 / 3.39 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 132.0 | 62.41 | 96.67 | 19.172 | 81218.2 / 3.64 | - | - | - | - |
| `meow_tproxy_vless_vision` | 28.1 | 44.79 | 53.71 | 21.786 | 86098.3 / 3.37 | - | - | - | - |
| `meow_tun_system_vless_vision` | 28.0 | 46.22 | 61.09 | 15.273 | 74208.6 / 3.22 | - | - | - | - |
| `honk_ss_aead` | 91.8 | 46.54 | 46.79 | 26.55 | 87641.8 / 3.17 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 145.4 | 65.81 | 88.13 | 21.479 | 86601.3 / 3.24 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 133.0 | 61.67 | 79.91 | 21.352 | 82199.0 / 3.47 | - | - | - | - |
| `meow_tproxy_ss_aead` | 23.7 | 43.21 | 63.11 | 24.589 | 90345.6 / 3.21 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.1 | 42.6 | 68.95 | 18.8 | 77248.0 / 3.05 | - | - | - | - |
| `honk_snell_v6` | 83.0 | 54.43 | 54.93 | 22.587 | 62644.4 / 4.27 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 159.8 | 65.87 | 87.61 | 16.102 | 58644.1 / 5.14 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 144.3 | 62.63 | 77.66 | 15.973 | 56124.3 / 5.41 | - | - | - | - |
| `meow_tproxy_snell_v6` | 23.4 | 43.51 | 61.45 | 14.453 | 57538.4 / 4.74 | - | - | - | - |
| `meow_tun_system_snell_v6` | 24.4 | 44.94 | 67.51 | 12.201 | 52949.2 / 4.54 | - | - | - | - |
| `honk_hy2` | 95.0 | 47.57 | 47.62 | 4.095 | 79813.6 / 3.17 | - | - | - | - |
| `singbox_ebpf_hy2` | 148.4 | 67.91 | 112.05 | 2.352 | 75141.4 / 3.44 | - | - | - | - |
| `singbox_tun_go_hy2` | 146.7 | 65.23 | 101.82 | 2.772 | 72415.1 / 3.62 | - | - | - | - |
| `meow_tproxy_hy2` | 26.3 | 44.17 | 56.01 | 3.025 | 70986.3 / 3.72 | - | - | - | - |
| `meow_tun_system_hy2` | 25.4 | 45.54 | 60.71 | 3.141 | 61199.2 / 3.89 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 134.01G / 191.8k / 42.3M | 68.05G / 125.2k / 118.2M | 65.69G / 115.6k / 84.5M | 64.76G / 127.9k / 49.8M | 28.88G / 104.0k / 66.0M |
| **VLESS+TLS** | 23.15G / 86.8k / 48.6M | 19.61G / 85.6k / 108.0M | 19.41G / 81.1k / 100.5M | 20.96G / 86.1k / 56.0M | 15.12G / 73.9k / 61.5M |
| **VLESS+Vision** | 21.54G / 82.1k / 53.0M | 19.26G / 85.5k / 112.2M | 19.17G / 81.2k / 96.7M | 21.79G / 86.1k / 53.7M | 15.27G / 74.2k / 61.1M |
| **SS AEAD** | 26.55G / 87.6k / 46.8M | 21.48G / 86.6k / 88.1M | 21.35G / 82.2k / 79.9M | 24.59G / 90.3k / 63.1M | 18.80G / 77.2k / 69.0M |
| **Snell v6** | 22.59G / 62.6k / 54.9M | 16.10G / 58.6k / 87.6M | 15.97G / 56.1k / 77.7M | 14.45G / 57.5k / 61.5M | 12.20G / 52.9k / 67.5M |
| **Hysteria2** | 4.09G / 79.8k / 47.6M | 2.35G / 75.1k / 112.0M | 2.77G / 72.4k / 101.8M | 3.02G / 71.0k / 56.0M | 3.14G / 61.2k / 60.7M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +96.9% (honk better) | +53.2% (honk better) | -64.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +95.2% (honk better) | +50.4% (honk better) | -64.4% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +104.0% (honk better) | +65.9% (honk better) | -49.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +18.0% (honk better) | +1.5% (honk better) | -55.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +19.2% (honk better) | +7.1% (honk better) | -51.6% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +11.9% (honk better) | -4.0% (sing-box better) | -52.8% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +12.4% (honk better) | +1.1% (honk better) | -45.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +23.6% (honk better) | +1.2% (honk better) | -46.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +24.3% (honk better) | +6.6% (honk better) | -41.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +40.3% (honk better) | +6.8% (honk better) | -37.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +41.4% (honk better) | +11.6% (honk better) | -29.3% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +74.1% (honk better) | +6.2% (honk better) | -57.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +47.7% (honk better) | +10.2% (honk better) | -53.2% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +106.9% (honk better) | +49.9% (honk better) | -14.9% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +364.0% (honk better) | +84.5% (honk better) | -35.9% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +10.5% (honk better) | +0.8% (honk better) | -13.1% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +53.2% (honk better) | +17.4% (honk better) | -20.9% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | -1.1% (meow-rs better) | -4.6% (meow-rs better) | -1.3% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +41.0% (honk better) | +10.7% (honk better) | -13.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +8.0% (honk better) | -3.0% (meow-rs better) | -25.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +41.2% (honk better) | +13.5% (honk better) | -32.1% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +56.3% (honk better) | +8.9% (honk better) | -10.6% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +85.1% (honk better) | +18.3% (honk better) | -18.6% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +35.4% (honk better) | +12.4% (honk better) | -15.0% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +30.4% (honk better) | +30.4% (honk better) | -21.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 168
  bar [134.014, 68.046, 68.642, 65.687, 64.761, 28.88, 23.149, 19.615, 19.414, 20.958, 15.115, 21.54, 19.257, 19.172, 21.786, 15.273, 26.55, 21.479, 21.352, 24.589, 18.8, 22.587, 16.102, 15.973, 14.453, 12.201, 4.095, 2.352, 2.772, 3.025, 3.141]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 148
  bar [42.32, 118.25, 118.89, 84.5, 49.75, 65.98, 48.63, 108.0, 100.54, 55.99, 61.48, 53.02, 112.24, 96.67, 53.71, 61.09, 46.79, 88.13, 79.91, 63.11, 68.95, 54.93, 87.61, 77.66, 61.45, 67.51, 47.62, 112.05, 101.82, 56.01, 60.71]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 230185
  bar [191821.5, 125209.4, 127545.0, 115619.9, 127932.7, 103960.1, 86822.8, 85557.3, 81070.1, 86113.4, 73932.5, 82145.2, 85543.2, 81218.2, 86098.3, 74208.6, 87641.8, 86601.3, 82199.0, 90345.6, 77248.0, 62644.4, 58644.1, 56124.3, 57538.4, 52949.2, 79813.6, 75141.4, 72415.1, 70986.3, 61199.2]
```
