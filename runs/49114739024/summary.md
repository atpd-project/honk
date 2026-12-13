# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.60 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 85.2 | 34.5 | 41.0 | 132.546 | 190643.8 / 2.87 | 31706.8 | 58448.1 / 0.795 | 82771.8 (0.815) | 34.73 |
| `singbox_ebpf_socket_assign_direct` | 132.2 | 64.89 | 114.28 | 68.335 | 124958.3 / 2.89 | 9147.2 | 73270.6 / 0.946 | 37934.1 (1.047) | 105.5 |
| `singbox_ebpf_packet_rewrite_direct` | 146.3 | 63.93 | 119.55 | 66.437 | 127526.6 / 2.81 | 8504.7 | 77402.2 / 0.91 | 43150.5 (0.97) | 111.25 |
| `singbox_tun_go_direct` | 188.2 | 61.4 | 85.08 | 65.986 | 115466.1 / 2.95 | 6669.5 | 70967.2 / 1.141 | 36703.3 (0.782) | 85.08 |
| `meow_tproxy_direct` | 25.7 | 43.01 | 53.17 | 64.959 | 127511.1 / 2.37 | 19351.7 | 59539.2 / 0.879 | 82686.9 (0.476) | 53.17 |
| `meow_tun_system_direct` | 24.7 | 44.41 | 65.32 | 29.812 | 104122.0 / 2.72 | 4609.5 | 59523.9 / 0.869 | 69697.5 (0.92) | 65.32 |
| `honk_vless_tls` | 90.0 | 42.02 | 46.27 | 18.928 | 83186.1 / 3.36 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 146.7 | 66.41 | 104.79 | 18.094 | 81006.9 / 3.7 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 132.8 | 63.08 | 97.86 | 17.209 | 76884.2 / 3.91 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.8 | 44.78 | 53.89 | 19.252 | 82276.4 / 3.41 | - | - | - | - |
| `meow_tun_system_vless_tls` | 28.5 | 46.2 | 59.18 | 14.211 | 71221.2 / 3.39 | - | - | - | - |
| `honk_vless_vision` | 97.8 | 55.05 | 62.55 | 18.341 | 78377.4 / 3.45 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 146.6 | 66.49 | 110.89 | 17.486 | 80687.2 / 3.66 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 134.1 | 63.28 | 103.92 | 16.971 | 76628.6 / 3.9 | - | - | - | - |
| `meow_tproxy_vless_vision` | 28.4 | 44.79 | 54.25 | 18.538 | 81913.0 / 3.37 | - | - | - | - |
| `meow_tun_system_vless_vision` | 29.4 | 46.17 | 61.75 | 14.543 | 71167.4 / 3.36 | - | - | - | - |
| `honk_ss_aead` | 103.3 | 46.7 | 46.7 | 23.458 | 85177.7 / 3.27 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 132.6 | 64.97 | 87.91 | 18.725 | 82440.3 / 3.57 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 132.3 | 62.65 | 79.6 | 18.184 | 78846.1 / 3.78 | - | - | - | - |
| `meow_tproxy_ss_aead` | 23.8 | 43.2 | 65.45 | 16.741 | 87137.7 / 3.24 | - | - | - | - |
| `meow_tun_system_ss_aead` | 23.7 | 44.6 | 69.32 | 14.88 | 74716.2 / 3.16 | - | - | - | - |
| `honk_snell_v6` | 84.1 | 54.6 | 54.82 | 16.869 | 64659.1 / 4.14 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 160.0 | 66.32 | 86.86 | 12.951 | 59698.1 / 5.17 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 133.2 | 62.75 | 77.18 | 12.856 | 57319.7 / 5.44 | - | - | - | - |
| `meow_tproxy_snell_v6` | 24.1 | 43.51 | 63.98 | 11.797 | 59555.3 / 4.63 | - | - | - | - |
| `meow_tun_system_snell_v6` | 23.8 | 44.96 | 69.2 | 10.389 | 53899.9 / 4.44 | - | - | - | - |
| `honk_hy2` | 84.1 | 48.09 | 56.41 | 3.051 | 72808.9 / 2.77 | - | - | - | - |
| `singbox_ebpf_hy2` | 163.3 | 68.16 | 108.82 | 2.488 | 33952.6 / 6.97 | - | - | - | - |
| `singbox_tun_go_hy2` | 150.8 | 65.25 | 97.12 | 2.623 | 32019.8 / 7.34 | - | - | - | - |
| `meow_tproxy_hy2` | 5928.4 | 44.17 | 59.05 | 2.739 | 68560.9 / 3.8 | - | - | - | - |
| `meow_tun_system_hy2` | 26.1 | 45.48 | 60.95 | 2.736 | 59231.1 / 4.03 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 132.55G / 190.6k / 41.0M | 68.33G / 125.0k / 114.3M | 65.99G / 115.5k / 85.1M | 64.96G / 127.5k / 53.2M | 29.81G / 104.1k / 65.3M |
| **VLESS+TLS** | 18.93G / 83.2k / 46.3M | 18.09G / 81.0k / 104.8M | 17.21G / 76.9k / 97.9M | 19.25G / 82.3k / 53.9M | 14.21G / 71.2k / 59.2M |
| **VLESS+Vision** | 18.34G / 78.4k / 62.5M | 17.49G / 80.7k / 110.9M | 16.97G / 76.6k / 103.9M | 18.54G / 81.9k / 54.2M | 14.54G / 71.2k / 61.8M |
| **SS AEAD** | 23.46G / 85.2k / 46.7M | 18.73G / 82.4k / 87.9M | 18.18G / 78.8k / 79.6M | 16.74G / 87.1k / 65.5M | 14.88G / 74.7k / 69.3M |
| **Snell v6** | 16.87G / 64.7k / 54.8M | 12.95G / 59.7k / 86.9M | 12.86G / 57.3k / 77.2M | 11.80G / 59.6k / 64.0M | 10.39G / 53.9k / 69.2M |
| **Hysteria2** | 3.05G / 72.8k / 56.4M | 2.49G / 34.0k / 108.8M | 2.62G / 32.0k / 97.1M | 2.74G / 68.6k / 59.0M | 2.74G / 59.2k / 61.0M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +94.0% (honk better) | +52.6% (honk better) | -64.1% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +99.5% (honk better) | +49.5% (honk better) | -65.7% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +100.9% (honk better) | +65.1% (honk better) | -51.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +4.6% (honk better) | +2.7% (honk better) | -55.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +10.0% (honk better) | +8.2% (honk better) | -52.7% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +4.9% (honk better) | -2.9% (sing-box better) | -43.6% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +8.1% (honk better) | +2.3% (honk better) | -39.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +25.3% (honk better) | +3.3% (honk better) | -46.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +29.0% (honk better) | +8.0% (honk better) | -41.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +30.3% (honk better) | +8.3% (honk better) | -36.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +31.2% (honk better) | +12.8% (honk better) | -29.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +22.6% (honk better) | +114.4% (honk better) | -48.2% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +16.3% (honk better) | +127.4% (honk better) | -41.9% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +104.0% (honk better) | +49.5% (honk better) | -22.9% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +344.6% (honk better) | +83.1% (honk better) | -37.2% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | -1.7% (meow-rs better) | +1.1% (honk better) | -14.1% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +33.2% (honk better) | +16.8% (honk better) | -21.8% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | -1.1% (meow-rs better) | -4.3% (meow-rs better) | +15.3% (meow-rs better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +26.1% (honk better) | +10.1% (honk better) | +1.3% (meow-rs better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +40.1% (honk better) | -2.2% (meow-rs better) | -28.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +57.6% (honk better) | +14.0% (honk better) | -32.6% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +43.0% (honk better) | +8.6% (honk better) | -14.3% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +62.4% (honk better) | +20.0% (honk better) | -20.8% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +11.4% (honk better) | +6.2% (honk better) | -4.5% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +11.5% (honk better) | +22.9% (honk better) | -7.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 166
  bar [132.546, 68.335, 66.437, 65.986, 64.959, 29.812, 18.928, 18.094, 17.209, 19.252, 14.211, 18.341, 17.486, 16.971, 18.538, 14.543, 23.458, 18.725, 18.184, 16.741, 14.88, 16.869, 12.951, 12.856, 11.797, 10.389, 3.051, 2.488, 2.623, 2.739, 2.736]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 149
  bar [41.0, 114.28, 119.55, 85.08, 53.17, 65.32, 46.27, 104.79, 97.86, 53.89, 59.18, 62.55, 110.89, 103.92, 54.25, 61.75, 46.7, 87.91, 79.6, 65.45, 69.32, 54.82, 86.86, 77.18, 63.98, 69.2, 56.41, 108.82, 97.12, 59.05, 60.95]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 228772
  bar [190643.8, 124958.3, 127526.6, 115466.1, 127511.1, 104122.0, 83186.1, 81006.9, 76884.2, 82276.4, 71221.2, 78377.4, 80687.2, 76628.6, 81913.0, 71167.4, 85177.7, 82440.3, 78846.1, 87137.7, 74716.2, 64659.1, 59698.1, 57319.7, 59555.3, 53899.9, 72808.9, 33952.6, 32019.8, 68560.9, 59231.1]
```
