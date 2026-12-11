# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `23.64 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 101.7 | 38.46 | 41.83 | 122.755 | 178961.7 / 2.86 | 28808.4 | 54350.1 / 0.856 | 77655.3 (0.754) | 30.56 |
| `singbox_ebpf_socket_assign_direct` | 137.7 | 64.6 | 115.34 | 62.96 | 119512.4 / 2.9 | 7452.3 | 69577.9 / 1.029 | 36852.7 (1.092) | 108.07 |
| `singbox_ebpf_packet_rewrite_direct` | 150.5 | 63.26 | 119.59 | 64.648 | 124011.6 / 2.86 | 8905.6 | 74905.6 / 0.959 | 41279.5 (1.004) | 113.3 |
| `singbox_tun_go_direct` | 205.7 | 61.67 | 85.35 | 60.666 | 111698.4 / 3.02 | 6264.4 | 70004.4 / 1.2 | 35869.4 (0.812) | 85.35 |
| `meow_tproxy_direct` | 40.3 | 42.76 | 52.2 | 59.189 | 124125.5 / 2.41 | 18701.9 | 58197.7 / 0.927 | 82937.6 (0.491) | 52.2 |
| `meow_tun_system_direct` | 24.7 | 44.44 | 64.27 | 24.659 | 100627.6 / 2.77 | 4609.3 | 58379.8 / 0.892 | 69546.6 (0.962) | 63.82 |
| `honk_vless_tls` | 110.0 | 45.87 | 48.31 | 20.994 | 83517.8 / 3.36 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 138.4 | 66.33 | 113.64 | 18.521 | 82317.5 / 3.54 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 152.6 | 62.22 | 101.94 | 17.789 | 77563.7 / 3.8 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.9 | 44.78 | 53.8 | 17.86 | 82804.2 / 3.38 | - | - | - | - |
| `meow_tun_system_vless_tls` | 30.2 | 46.24 | 58.96 | 13.663 | 70747.6 / 3.38 | - | - | - | - |
| `honk_vless_vision` | 86.3 | 48.74 | 52.84 | 19.766 | 78735.4 / 3.54 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 140.0 | 66.2 | 111.8 | 17.777 | 81283.6 / 3.57 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 152.2 | 62.77 | 99.56 | 17.141 | 77133.5 / 3.84 | - | - | - | - |
| `meow_tproxy_vless_vision` | 30.1 | 44.78 | 57.68 | 17.885 | 82520.7 / 3.47 | - | - | - | - |
| `meow_tun_system_vless_vision` | 30.4 | 46.2 | 61.04 | 13.524 | 71137.9 / 3.34 | - | - | - | - |
| `honk_ss_aead` | 85.0 | 39.59 | 40.55 | 23.195 | 83565.1 / 3.3 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 149.7 | 65.48 | 89.04 | 19.423 | 82884.6 / 3.42 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 134.7 | 62.46 | 80.91 | 18.451 | 78916.0 / 3.65 | - | - | - | - |
| `meow_tproxy_ss_aead` | 25.3 | 43.2 | 64.94 | 21.811 | 86560.8 / 3.32 | - | - | - | - |
| `meow_tun_system_ss_aead` | 25.2 | 44.6 | 68.67 | 17.186 | 74381.8 / 3.17 | - | - | - | - |
| `honk_snell_v6` | 86.7 | 46.52 | 46.54 | 15.891 | 56868.5 / 4.66 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 147.5 | 65.47 | 85.28 | 14.982 | 56631.2 / 5.35 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 136.4 | 62.26 | 77.55 | 14.742 | 53700.6 / 5.62 | - | - | - | - |
| `meow_tproxy_snell_v6` | 25.0 | 43.51 | 63.36 | 13.656 | 55939.6 / 4.99 | - | - | - | - |
| `meow_tun_system_snell_v6` | 24.8 | 44.95 | 67.46 | 11.333 | 51279.8 / 4.73 | - | - | - | - |
| `honk_hy2` | 85.4 | 52.75 | 52.88 | 3.768 | 76821.5 / 3.31 | - | - | - | - |
| `singbox_ebpf_hy2` | 152.3 | 68.22 | 109.68 | 2.409 | 72510.7 / 3.58 | - | - | - | - |
| `singbox_tun_go_hy2` | 138.0 | 64.72 | 99.39 | 2.875 | 69488.9 / 3.77 | - | - | - | - |
| `meow_tproxy_hy2` | 26.4 | 44.17 | 59.1 | 2.927 | 68423.3 / 3.79 | - | - | - | - |
| `meow_tun_system_hy2` | 28.1 | 47.58 | 62.2 | 3.088 | 59295.7 / 4.03 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 122.75G / 179.0k / 41.8M | 62.96G / 119.5k / 115.3M | 60.67G / 111.7k / 85.3M | 59.19G / 124.1k / 52.2M | 24.66G / 100.6k / 64.3M |
| **VLESS+TLS** | 20.99G / 83.5k / 48.3M | 18.52G / 82.3k / 113.6M | 17.79G / 77.6k / 101.9M | 17.86G / 82.8k / 53.8M | 13.66G / 70.7k / 59.0M |
| **VLESS+Vision** | 19.77G / 78.7k / 52.8M | 17.78G / 81.3k / 111.8M | 17.14G / 77.1k / 99.6M | 17.89G / 82.5k / 57.7M | 13.52G / 71.1k / 61.0M |
| **SS AEAD** | 23.20G / 83.6k / 40.5M | 19.42G / 82.9k / 89.0M | 18.45G / 78.9k / 80.9M | 21.81G / 86.6k / 64.9M | 17.19G / 74.4k / 68.7M |
| **Snell v6** | 15.89G / 56.9k / 46.5M | 14.98G / 56.6k / 85.3M | 14.74G / 53.7k / 77.5M | 13.66G / 55.9k / 63.4M | 11.33G / 51.3k / 67.5M |
| **Hysteria2** | 3.77G / 76.8k / 52.9M | 2.41G / 72.5k / 109.7M | 2.88G / 69.5k / 99.4M | 2.93G / 68.4k / 59.1M | 3.09G / 59.3k / 62.2M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +95.0% (honk better) | +49.7% (honk better) | -63.7% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +89.9% (honk better) | +44.3% (honk better) | -65.0% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +102.3% (honk better) | +60.2% (honk better) | -51.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +13.4% (honk better) | +1.5% (honk better) | -57.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +18.0% (honk better) | +7.7% (honk better) | -52.6% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +11.2% (honk better) | -3.1% (sing-box better) | -52.7% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +15.3% (honk better) | +2.1% (honk better) | -46.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +19.4% (honk better) | +0.8% (honk better) | -54.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +25.7% (honk better) | +5.9% (honk better) | -49.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +6.1% (honk better) | +0.4% (honk better) | -45.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +7.8% (honk better) | +5.9% (honk better) | -40.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +56.4% (honk better) | +5.9% (honk better) | -51.8% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +31.1% (honk better) | +10.6% (honk better) | -46.8% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +107.4% (honk better) | +44.2% (honk better) | -19.9% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +397.8% (honk better) | +77.8% (honk better) | -34.9% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +17.5% (honk better) | +0.9% (honk better) | -10.2% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +53.7% (honk better) | +18.1% (honk better) | -18.1% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +10.5% (honk better) | -4.6% (meow-rs better) | -8.4% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +46.2% (honk better) | +10.7% (honk better) | -13.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +6.3% (honk better) | -3.5% (meow-rs better) | -37.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +35.0% (honk better) | +12.3% (honk better) | -40.9% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +16.4% (honk better) | +1.7% (honk better) | -26.5% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +40.2% (honk better) | +10.9% (honk better) | -31.0% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +28.7% (honk better) | +12.3% (honk better) | -10.5% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +22.0% (honk better) | +29.6% (honk better) | -15.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 154
  bar [122.755, 62.96, 64.648, 60.666, 59.189, 24.659, 20.994, 18.521, 17.789, 17.86, 13.663, 19.766, 17.777, 17.141, 17.885, 13.524, 23.195, 19.423, 18.451, 21.811, 17.186, 15.891, 14.982, 14.742, 13.656, 11.333, 3.768, 2.409, 2.875, 2.927, 3.088]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 149
  bar [41.83, 115.34, 119.59, 85.35, 52.2, 64.27, 48.31, 113.64, 101.94, 53.8, 58.96, 52.84, 111.8, 99.56, 57.68, 61.04, 40.55, 89.04, 80.91, 64.94, 68.67, 46.54, 85.28, 77.55, 63.36, 67.46, 52.88, 109.68, 99.39, 59.1, 62.2]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 214754
  bar [178961.7, 119512.4, 124011.6, 111698.4, 124125.5, 100627.6, 83517.8, 82317.5, 77563.7, 82804.2, 70747.6, 78735.4, 81283.6, 77133.5, 82520.7, 71137.9, 83565.1, 82884.6, 78916.0, 86560.8, 74381.8, 56868.5, 56631.2, 53700.6, 55939.6, 51279.8, 76821.5, 72510.7, 69488.9, 68423.3, 59295.7]
```
