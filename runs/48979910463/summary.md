# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.33 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 86.1 | 39.0 | 39.04 | 133.649 | 189772.1 / 2.9 | 31449.9 | 58219.3 / 0.801 | 77063.0 (0.739) | 34.95 |
| `singbox_ebpf_socket_assign_direct` | 160.4 | 64.47 | 113.47 | 66.714 | 121480.7 / 2.9 | 9016.2 | 70652.9 / 1.017 | 36605.7 (1.078) | 103.23 |
| `singbox_ebpf_packet_rewrite_direct` | 138.8 | 63.99 | 119.7 | 66.126 | 125518.4 / 2.81 | 8270.6 | 74331.2 / 0.952 | 41897.4 (0.967) | 112.99 |
| `singbox_tun_go_direct` | 215.6 | 61.94 | 84.34 | 61.695 | 112067.2 / 3.11 | 5720.9 | 69858.7 / 1.227 | 35710.0 (0.831) | 84.34 |
| `meow_tproxy_direct` | 27.3 | 43.0 | 49.62 | 63.856 | 125635.7 / 2.39 | 19170.3 | 58674.1 / 0.901 | 82612.4 (0.466) | 49.16 |
| `meow_tun_system_direct` | 24.1 | 44.46 | 67.39 | 27.115 | 101518.4 / 2.81 | 4610.5 | 59014.7 / 0.911 | 69734.2 (0.94) | 65.43 |
| `honk_vless_tls` | 106.7 | 48.46 | 50.07 | 23.049 | 85752.6 / 3.45 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 134.9 | 67.05 | 111.79 | 19.709 | 84337.7 / 3.47 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 145.9 | 63.58 | 105.87 | 19.172 | 79815.7 / 3.67 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.4 | 44.78 | 53.79 | 20.108 | 84507.6 / 3.44 | - | - | - | - |
| `meow_tun_system_vless_tls` | 29.9 | 44.13 | 57.68 | 14.261 | 72058.4 / 3.33 | - | - | - | - |
| `honk_vless_vision` | 97.4 | 48.14 | 48.81 | 20.919 | 80495.7 / 3.51 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 137.4 | 66.42 | 106.36 | 18.439 | 83256.9 / 3.53 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 134.1 | 62.95 | 98.41 | 17.98 | 78676.7 / 3.78 | - | - | - | - |
| `meow_tproxy_vless_vision` | 29.6 | 44.78 | 53.55 | 19.51 | 84033.2 / 3.37 | - | - | - | - |
| `meow_tun_system_vless_vision` | 29.5 | 46.2 | 61.56 | 13.818 | 71768.2 / 3.34 | - | - | - | - |
| `honk_ss_aead` | 83.9 | 54.56 | 54.56 | 24.385 | 85372.9 / 3.22 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 148.2 | 64.29 | 89.23 | 20.426 | 85228.5 / 3.34 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 132.3 | 62.07 | 80.49 | 19.879 | 81090.9 / 3.59 | - | - | - | - |
| `meow_tproxy_ss_aead` | 24.6 | 43.21 | 63.61 | 22.812 | 88537.4 / 3.33 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.4 | 44.64 | 69.24 | 18.121 | 75522.6 / 3.11 | - | - | - | - |
| `honk_snell_v6` | 101.2 | 47.99 | 49.62 | 20.897 | 60969.3 / 4.38 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 148.9 | 65.49 | 86.02 | 15.188 | 56243.6 / 5.44 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 121.0 | 61.82 | 76.95 | 15.322 | 54551.2 / 5.78 | - | - | - | - |
| `meow_tproxy_snell_v6` | 23.7 | 43.51 | 62.41 | 14.089 | 56040.6 / 4.96 | - | - | - | - |
| `meow_tun_system_snell_v6` | 25.3 | 44.94 | 67.37 | 11.448 | 51373.6 / 4.77 | - | - | - | - |
| `honk_hy2` | 85.3 | 41.46 | 41.76 | 3.953 | 77538.9 / 3.36 | - | - | - | - |
| `singbox_ebpf_hy2` | 150.5 | 67.42 | 110.89 | 2.51 | 74012.1 / 3.47 | - | - | - | - |
| `singbox_tun_go_hy2` | 148.4 | 65.06 | 100.04 | 3.681 | 71184.5 / 3.72 | - | - | - | - |
| `meow_tproxy_hy2` | 25.5 | 44.17 | 58.24 | 3.013 | 69660.4 / 3.79 | - | - | - | - |
| `meow_tun_system_hy2` | 26.2 | 47.51 | 60.91 | 3.123 | 60291.1 / 4.01 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 133.65G / 189.8k / 39.0M | 66.71G / 121.5k / 113.5M | 61.70G / 112.1k / 84.3M | 63.86G / 125.6k / 49.6M | 27.11G / 101.5k / 67.4M |
| **VLESS+TLS** | 23.05G / 85.8k / 50.1M | 19.71G / 84.3k / 111.8M | 19.17G / 79.8k / 105.9M | 20.11G / 84.5k / 53.8M | 14.26G / 72.1k / 57.7M |
| **VLESS+Vision** | 20.92G / 80.5k / 48.8M | 18.44G / 83.3k / 106.4M | 17.98G / 78.7k / 98.4M | 19.51G / 84.0k / 53.5M | 13.82G / 71.8k / 61.6M |
| **SS AEAD** | 24.39G / 85.4k / 54.6M | 20.43G / 85.2k / 89.2M | 19.88G / 81.1k / 80.5M | 22.81G / 88.5k / 63.6M | 18.12G / 75.5k / 69.2M |
| **Snell v6** | 20.90G / 61.0k / 49.6M | 15.19G / 56.2k / 86.0M | 15.32G / 54.6k / 77.0M | 14.09G / 56.0k / 62.4M | 11.45G / 51.4k / 67.4M |
| **Hysteria2** | 3.95G / 77.5k / 41.8M | 2.51G / 74.0k / 110.9M | 3.68G / 71.2k / 100.0M | 3.01G / 69.7k / 58.2M | 3.12G / 60.3k / 60.9M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +100.3% (honk better) | +56.2% (honk better) | -65.6% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +102.1% (honk better) | +51.2% (honk better) | -67.4% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +116.6% (honk better) | +69.3% (honk better) | -53.7% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +16.9% (honk better) | +1.7% (honk better) | -55.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +20.2% (honk better) | +7.4% (honk better) | -52.7% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +13.4% (honk better) | -3.3% (sing-box better) | -54.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +16.3% (honk better) | +2.3% (honk better) | -50.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +19.4% (honk better) | +0.2% (honk better) | -38.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +22.7% (honk better) | +5.3% (honk better) | -32.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +37.6% (honk better) | +8.4% (honk better) | -42.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +36.4% (honk better) | +11.8% (honk better) | -35.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +57.5% (honk better) | +4.8% (honk better) | -62.3% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +7.4% (honk better) | +8.9% (honk better) | -58.3% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +109.3% (honk better) | +51.0% (honk better) | -21.3% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +392.9% (honk better) | +86.9% (honk better) | -42.1% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +14.6% (honk better) | +1.5% (honk better) | -6.9% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +61.6% (honk better) | +19.0% (honk better) | -13.2% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +7.2% (honk better) | -4.2% (meow-rs better) | -8.9% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +51.4% (honk better) | +12.2% (honk better) | -20.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +6.9% (honk better) | -3.6% (meow-rs better) | -14.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +34.6% (honk better) | +13.0% (honk better) | -21.2% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +48.3% (honk better) | +8.8% (honk better) | -20.5% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +82.5% (honk better) | +18.7% (honk better) | -26.3% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +31.2% (honk better) | +11.3% (honk better) | -28.3% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +26.6% (honk better) | +28.6% (honk better) | -31.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 168
  bar [133.649, 66.714, 66.126, 61.695, 63.856, 27.115, 23.049, 19.709, 19.172, 20.108, 14.261, 20.919, 18.439, 17.98, 19.51, 13.818, 24.385, 20.426, 19.879, 22.812, 18.121, 20.897, 15.188, 15.322, 14.089, 11.448, 3.953, 2.51, 3.681, 3.013, 3.123]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 149
  bar [39.04, 113.47, 119.7, 84.34, 49.62, 67.39, 50.07, 111.79, 105.87, 53.79, 57.68, 48.81, 106.36, 98.41, 53.55, 61.56, 54.56, 89.23, 80.49, 63.61, 69.24, 49.62, 86.02, 76.95, 62.41, 67.37, 41.76, 110.89, 100.04, 58.24, 60.91]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 227726
  bar [189772.1, 121480.7, 125518.4, 112067.2, 125635.7, 101518.4, 85752.6, 84337.7, 79815.7, 84507.6, 72058.4, 80495.7, 83256.9, 78676.7, 84033.2, 71768.2, 85372.9, 85228.5, 81090.9, 88537.4, 75522.6, 60969.3, 56243.6, 54551.2, 56040.6, 51373.6, 77538.9, 74012.1, 71184.5, 69660.4, 60291.1]
```
