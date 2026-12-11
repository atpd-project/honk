# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `30.46 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 104.9 | 53.82 | 53.87 | 128.821 | 187698.8 / 2.84 | 30544.1 | 57291.7 / 0.812 | 69087.6 (0.794) | 34.31 |
| `singbox_ebpf_socket_assign_direct` | 163.7 | 64.81 | 114.13 | 64.218 | 120661.0 / 2.87 | 7309.9 | 71177.2 / 1.01 | 36856.8 (1.058) | 106.86 |
| `singbox_ebpf_packet_rewrite_direct` | 134.6 | 63.81 | 119.18 | 64.352 | 122949.3 / 2.88 | 8481.2 | 73402.2 / 1.02 | 41064.9 (1.038) | 109.52 |
| `singbox_tun_go_direct` | 192.2 | 61.52 | 85.22 | 62.675 | 112873.2 / 3.13 | 5962.1 | 70078.0 / 1.208 | 35921.3 (0.803) | 85.22 |
| `meow_tproxy_direct` | 26.7 | 43.0 | 52.67 | 59.504 | 123003.2 / 2.46 | 18682.1 | 57866.5 / 0.919 | 82291.4 (0.513) | 52.67 |
| `meow_tun_system_direct` | 24.3 | 42.48 | 65.3 | 25.812 | 101807.7 / 2.8 | 4609.9 | 57463.5 / 0.93 | 69472.6 (0.984) | 65.3 |
| `honk_vless_tls` | 126.1 | 57.82 | 57.82 | 21.527 | 84686.5 / 3.46 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 152.2 | 66.4 | 109.29 | 18.484 | 82128.9 / 3.55 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 138.7 | 62.5 | 100.83 | 18.364 | 79039.2 / 3.8 | - | - | - | - |
| `meow_tproxy_vless_tls` | 29.5 | 44.79 | 54.07 | 20.251 | 84606.2 / 3.42 | - | - | - | - |
| `meow_tun_system_vless_tls` | 28.5 | 46.2 | 61.43 | 14.192 | 72738.6 / 3.26 | - | - | - | - |
| `honk_vless_vision` | 84.7 | 51.92 | 52.54 | 21.162 | 80587.8 / 3.47 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 134.2 | 66.26 | 109.62 | 18.099 | 82375.1 / 3.53 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 135.4 | 63.39 | 102.42 | 17.687 | 78307.1 / 3.79 | - | - | - | - |
| `meow_tproxy_vless_vision` | 29.5 | 44.78 | 56.15 | 19.51 | 84649.4 / 3.48 | - | - | - | - |
| `meow_tun_system_vless_vision` | 29.1 | 46.24 | 62.43 | 14.358 | 72351.2 / 3.33 | - | - | - | - |
| `honk_ss_aead` | 84.0 | 49.12 | 49.12 | 25.47 | 86028.7 / 3.31 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 148.5 | 65.93 | 89.58 | 20.054 | 84038.3 / 3.4 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 146.6 | 61.96 | 81.25 | 18.983 | 79195.6 / 3.68 | - | - | - | - |
| `meow_tproxy_ss_aead` | 24.4 | 43.2 | 65.55 | 22.027 | 87127.1 / 3.3 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.0 | 44.62 | 69.43 | 17.194 | 74655.1 / 3.15 | - | - | - | - |
| `honk_snell_v6` | 85.8 | 55.18 | 56.09 | 19.661 | 57323.3 / 4.63 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 148.9 | 65.74 | 86.06 | 15.283 | 56926.9 / 5.27 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 145.1 | 62.3 | 77.35 | 15.293 | 54774.1 / 5.53 | - | - | - | - |
| `meow_tproxy_snell_v6` | 24.6 | 43.52 | 63.29 | 13.989 | 56172.3 / 4.81 | - | - | - | - |
| `meow_tun_system_snell_v6` | 24.2 | 44.94 | 67.03 | 11.773 | 50894.1 / 4.79 | - | - | - | - |
| `honk_hy2` | 90.3 | 50.58 | 50.58 | 3.416 | 77087.9 / 3.28 | - | - | - | - |
| `singbox_ebpf_hy2` | 151.5 | 68.13 | 113.41 | 2.963 | 72766.1 / 3.56 | - | - | - | - |
| `singbox_tun_go_hy2` | 137.8 | 65.85 | 100.54 | 2.67 | 69813.7 / 3.76 | - | - | - | - |
| `meow_tproxy_hy2` | 26.4 | 44.18 | 58.4 | 2.996 | 68803.4 / 3.82 | - | - | - | - |
| `meow_tun_system_hy2` | 26.0 | 45.59 | 58.26 | 3.125 | 59447.1 / 4.06 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 128.82G / 187.7k / 53.9M | 64.22G / 120.7k / 114.1M | 62.67G / 112.9k / 85.2M | 59.50G / 123.0k / 52.7M | 25.81G / 101.8k / 65.3M |
| **VLESS+TLS** | 21.53G / 84.7k / 57.8M | 18.48G / 82.1k / 109.3M | 18.36G / 79.0k / 100.8M | 20.25G / 84.6k / 54.1M | 14.19G / 72.7k / 61.4M |
| **VLESS+Vision** | 21.16G / 80.6k / 52.5M | 18.10G / 82.4k / 109.6M | 17.69G / 78.3k / 102.4M | 19.51G / 84.6k / 56.1M | 14.36G / 72.4k / 62.4M |
| **SS AEAD** | 25.47G / 86.0k / 49.1M | 20.05G / 84.0k / 89.6M | 18.98G / 79.2k / 81.2M | 22.03G / 87.1k / 65.5M | 17.19G / 74.7k / 69.4M |
| **Snell v6** | 19.66G / 57.3k / 56.1M | 15.28G / 56.9k / 86.1M | 15.29G / 54.8k / 77.3M | 13.99G / 56.2k / 63.3M | 11.77G / 50.9k / 67.0M |
| **Hysteria2** | 3.42G / 77.1k / 50.6M | 2.96G / 72.8k / 113.4M | 2.67G / 69.8k / 100.5M | 3.00G / 68.8k / 58.4M | 3.12G / 59.4k / 58.3M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +100.6% (honk better) | +55.6% (honk better) | -52.8% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +100.2% (honk better) | +52.7% (honk better) | -54.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +105.5% (honk better) | +66.3% (honk better) | -36.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +16.5% (honk better) | +3.1% (honk better) | -47.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +17.2% (honk better) | +7.1% (honk better) | -42.7% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +16.9% (honk better) | -2.2% (sing-box better) | -52.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +19.6% (honk better) | +2.9% (honk better) | -48.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +27.0% (honk better) | +2.4% (honk better) | -45.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +34.2% (honk better) | +8.6% (honk better) | -39.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +28.6% (honk better) | +0.7% (honk better) | -34.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +28.6% (honk better) | +4.7% (honk better) | -27.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +15.3% (honk better) | +5.9% (honk better) | -55.4% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +27.9% (honk better) | +10.4% (honk better) | -49.7% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +116.5% (honk better) | +52.6% (honk better) | +2.3% (meow-rs better) |
| Direct (honk eBPF vs meow-rs TUN system) | +399.1% (honk better) | +84.4% (honk better) | -17.5% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +6.3% (honk better) | +0.1% (honk better) | +6.9% (meow-rs better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +51.7% (honk better) | +16.4% (honk better) | -5.9% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +8.5% (honk better) | -4.8% (meow-rs better) | -6.4% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +47.4% (honk better) | +11.4% (honk better) | -15.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +15.6% (honk better) | -1.3% (meow-rs better) | -25.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +48.1% (honk better) | +15.2% (honk better) | -29.3% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +40.5% (honk better) | +2.0% (honk better) | -11.4% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +67.0% (honk better) | +12.6% (honk better) | -16.3% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +14.0% (honk better) | +12.0% (honk better) | -13.4% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +9.3% (honk better) | +29.7% (honk better) | -13.2% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 162
  bar [128.821, 64.218, 64.352, 62.675, 59.504, 25.812, 21.527, 18.484, 18.364, 20.251, 14.192, 21.162, 18.099, 17.687, 19.51, 14.358, 25.47, 20.054, 18.983, 22.027, 17.194, 19.661, 15.283, 15.293, 13.989, 11.773, 3.416, 2.963, 2.67, 2.996, 3.125]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 148
  bar [53.87, 114.13, 119.18, 85.22, 52.67, 65.3, 57.82, 109.29, 100.83, 54.07, 61.43, 52.54, 109.62, 102.42, 56.15, 62.43, 49.12, 89.58, 81.25, 65.55, 69.43, 56.09, 86.06, 77.35, 63.29, 67.03, 50.58, 113.41, 100.54, 58.4, 58.26]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 225238
  bar [187698.8, 120661.0, 122949.3, 112873.2, 123003.2, 101807.7, 84686.5, 82128.9, 79039.2, 84606.2, 72738.6, 80587.8, 82375.1, 78307.1, 84649.4, 72351.2, 86028.7, 84038.3, 79195.6, 87127.1, 74655.1, 57323.3, 56926.9, 54774.1, 56172.3, 50894.1, 77087.9, 72766.1, 69813.7, 68803.4, 59447.1]
```
