# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.60 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 97.8 | 39.07 | 39.22 | 132.283 | 191869.2 / 2.74 | 27383.3 | 58543.8 / 0.802 | 92793.1 (0.839) | 31.07 |
| `singbox_ebpf_socket_assign_direct` | 146.5 | 64.62 | 115.96 | 67.384 | 122915.2 / 2.89 | 10339.5 | 73858.1 / 0.984 | 37619.4 (1.052) | 104.32 |
| `singbox_ebpf_packet_rewrite_direct` | 133.8 | 64.29 | 119.99 | 64.073 | 127270.2 / 2.73 | 8937.5 | 76103.3 / 0.98 | 41545.8 (1.017) | 114.33 |
| `singbox_tun_go_direct` | 204.2 | 62.22 | 87.4 | 62.962 | 113101.3 / 3.05 | 6408.1 | 70079.1 / 1.142 | 36039.0 (0.815) | 87.4 |
| `meow_tproxy_direct` | 28.2 | 43.01 | 49.7 | 61.177 | 124397.0 / 2.43 | 18418.6 | 58733.5 / 0.919 | 83987.6 (0.449) | 47.97 |
| `meow_tun_system_direct` | 24.9 | 44.44 | 62.91 | 26.282 | 102718.3 / 2.73 | 4609.1 | 58913.7 / 0.882 | 69300.2 (0.951) | 62.91 |
| `honk_vless_tls` | 99.8 | 41.47 | 48.5 | 16.229 | 80235.5 / 3.51 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 136.1 | 66.31 | 102.83 | 16.322 | 81192.5 / 3.68 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 133.2 | 62.92 | 101.88 | 15.816 | 76787.3 / 3.91 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.7 | 44.78 | 54.28 | 16.232 | 81584.6 / 3.41 | - | - | - | - |
| `meow_tun_system_vless_tls` | 29.6 | 46.2 | 59.87 | 13.454 | 70872.4 / 3.42 | - | - | - | - |
| `honk_vless_vision` | 84.0 | 41.87 | 50.43 | 15.738 | 77536.3 / 3.52 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 148.1 | 65.94 | 112.81 | 15.687 | 79786.6 / 3.76 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 136.0 | 62.87 | 103.23 | 15.293 | 75415.9 / 3.87 | - | - | - | - |
| `meow_tproxy_vless_vision` | 29.1 | 44.78 | 56.07 | 16.065 | 79979.2 / 3.41 | - | - | - | - |
| `meow_tun_system_vless_vision` | 28.8 | 46.22 | 59.76 | 12.889 | 68616.8 / 3.55 | - | - | - | - |
| `honk_ss_aead` | 86.2 | 47.1 | 48.07 | 22.183 | 84029.8 / 3.26 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 148.2 | 65.17 | 89.11 | 18.205 | 82554.2 / 3.54 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 135.3 | 62.31 | 80.26 | 17.8 | 78519.2 / 3.84 | - | - | - | - |
| `meow_tproxy_ss_aead` | 24.5 | 43.2 | 63.27 | 16.616 | 85806.4 / 3.34 | - | - | - | - |
| `meow_tun_system_ss_aead` | 23.8 | 46.66 | 69.43 | 14.705 | 74650.9 / 3.17 | - | - | - | - |
| `honk_snell_v6` | 100.3 | 46.52 | 49.36 | 13.417 | 64468.4 / 4.13 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 148.1 | 65.27 | 85.94 | 11.381 | 59999.3 / 5.13 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 135.0 | 62.37 | 77.5 | 11.512 | 57565.9 / 5.39 | - | - | - | - |
| `meow_tproxy_snell_v6` | 25.2 | 43.51 | 61.14 | 10.687 | 59234.2 / 4.65 | - | - | - | - |
| `meow_tun_system_snell_v6` | 23.7 | 44.94 | 68.04 | 9.586 | 53635.1 / 4.39 | - | - | - | - |
| `honk_hy2` | 85.2 | 46.48 | 56.72 | 3.034 | 73551.7 / 2.71 | - | - | - | - |
| `singbox_ebpf_hy2` | 135.8 | 67.54 | 107.12 | 2.929 | 34082.7 / 6.84 | - | - | - | - |
| `singbox_tun_go_hy2` | 121.4 | 64.59 | 96.29 | 2.48 | 32857.3 / 6.98 | - | - | - | - |
| `meow_tproxy_hy2` | 6159.2 | 44.17 | 59.44 | 2.695 | 69398.6 / 3.76 | - | - | - | - |
| `meow_tun_system_hy2` | 25.3 | 45.57 | 60.8 | 2.692 | 60331.7 / 3.98 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 132.28G / 191.9k / 39.2M | 67.38G / 122.9k / 116.0M | 62.96G / 113.1k / 87.4M | 61.18G / 124.4k / 49.7M | 26.28G / 102.7k / 62.9M |
| **VLESS+TLS** | 16.23G / 80.2k / 48.5M | 16.32G / 81.2k / 102.8M | 15.82G / 76.8k / 101.9M | 16.23G / 81.6k / 54.3M | 13.45G / 70.9k / 59.9M |
| **VLESS+Vision** | 15.74G / 77.5k / 50.4M | 15.69G / 79.8k / 112.8M | 15.29G / 75.4k / 103.2M | 16.07G / 80.0k / 56.1M | 12.89G / 68.6k / 59.8M |
| **SS AEAD** | 22.18G / 84.0k / 48.1M | 18.20G / 82.6k / 89.1M | 17.80G / 78.5k / 80.3M | 16.62G / 85.8k / 63.3M | 14.71G / 74.7k / 69.4M |
| **Snell v6** | 13.42G / 64.5k / 49.4M | 11.38G / 60.0k / 85.9M | 11.51G / 57.6k / 77.5M | 10.69G / 59.2k / 61.1M | 9.59G / 53.6k / 68.0M |
| **Hysteria2** | 3.03G / 73.6k / 56.7M | 2.93G / 34.1k / 107.1M | 2.48G / 32.9k / 96.3M | 2.69G / 69.4k / 59.4M | 2.69G / 60.3k / 60.8M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +96.3% (honk better) | +56.1% (honk better) | -66.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +106.5% (honk better) | +50.8% (honk better) | -67.3% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +110.1% (honk better) | +69.6% (honk better) | -55.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | -0.6% (sing-box better) | -1.2% (sing-box better) | -52.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +2.6% (honk better) | +4.5% (honk better) | -52.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +0.3% (honk better) | -2.8% (sing-box better) | -55.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +2.9% (honk better) | +2.8% (honk better) | -51.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +21.9% (honk better) | +1.8% (honk better) | -46.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +24.6% (honk better) | +7.0% (honk better) | -40.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +17.9% (honk better) | +7.4% (honk better) | -42.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +16.5% (honk better) | +12.0% (honk better) | -36.3% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +3.6% (honk better) | +115.8% (honk better) | -47.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +22.3% (honk better) | +123.9% (honk better) | -41.1% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +116.2% (honk better) | +54.2% (honk better) | -21.1% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +403.3% (honk better) | +86.8% (honk better) | -37.7% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | -0.0% (meow-rs better) | -1.7% (meow-rs better) | -10.6% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +20.6% (honk better) | +13.2% (honk better) | -19.0% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | -2.0% (meow-rs better) | -3.1% (meow-rs better) | -10.1% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +22.1% (honk better) | +13.0% (honk better) | -15.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +33.5% (honk better) | -2.1% (meow-rs better) | -24.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +50.9% (honk better) | +12.6% (honk better) | -30.8% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +25.5% (honk better) | +8.8% (honk better) | -19.3% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +40.0% (honk better) | +20.2% (honk better) | -27.5% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +12.6% (honk better) | +6.0% (honk better) | -4.6% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +12.7% (honk better) | +21.9% (honk better) | -6.7% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 166
  bar [132.283, 67.384, 64.073, 62.962, 61.177, 26.282, 16.229, 16.322, 15.816, 16.232, 13.454, 15.738, 15.687, 15.293, 16.065, 12.889, 22.183, 18.205, 17.8, 16.616, 14.705, 13.417, 11.381, 11.512, 10.687, 9.586, 3.034, 2.929, 2.48, 2.695, 2.692]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 149
  bar [39.22, 115.96, 119.99, 87.4, 49.7, 62.91, 48.5, 102.83, 101.88, 54.28, 59.87, 50.43, 112.81, 103.23, 56.07, 59.76, 48.07, 89.11, 80.26, 63.27, 69.43, 49.36, 85.94, 77.5, 61.14, 68.04, 56.72, 107.12, 96.29, 59.44, 60.8]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 230243
  bar [191869.2, 122915.2, 127270.2, 113101.3, 124397.0, 102718.3, 80235.5, 81192.5, 76787.3, 81584.6, 70872.4, 77536.3, 79786.6, 75415.9, 79979.2, 68616.8, 84029.8, 82554.2, 78519.2, 85806.4, 74650.9, 64468.4, 59999.3, 57565.9, 59234.2, 53635.1, 73551.7, 34082.7, 32857.3, 69398.6, 60331.7]
```
