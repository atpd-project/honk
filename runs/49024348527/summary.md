# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `26.34 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 89.1 | 46.68 | 46.73 | 132.248 | 188169.4 / 2.71 | 27611.8 | 58036.5 / 0.81 | 92187.0 (0.805) | 35.36 |
| `singbox_ebpf_socket_assign_direct` | 150.7 | 64.56 | 116.36 | 64.065 | 122830.0 / 2.88 | 8734.9 | 71352.2 / 1.012 | 36588.8 (1.084) | 105.67 |
| `singbox_ebpf_packet_rewrite_direct` | 148.2 | 63.53 | 121.37 | 64.0 | 124379.1 / 2.86 | 8676.9 | 75191.4 / 0.935 | 41141.8 (1.029) | 110.5 |
| `singbox_tun_go_direct` | 202.9 | 61.56 | 84.85 | 63.512 | 114707.4 / 2.94 | 6149.7 | 71103.9 / 1.168 | 35930.8 (0.784) | 84.85 |
| `meow_tproxy_direct` | 27.8 | 43.01 | 49.55 | 61.865 | 126268.1 / 2.38 | 19026.2 | 60180.2 / 0.903 | 83019.3 (0.492) | 48.73 |
| `meow_tun_system_direct` | 24.4 | 44.44 | 65.99 | 27.132 | 102900.1 / 2.69 | 4610.1 | 60069.0 / 0.872 | 70433.3 (0.844) | 65.99 |
| `honk_vless_tls` | 103.4 | 42.08 | 45.43 | 23.007 | 85922.2 / 3.42 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.7 | 67.12 | 104.67 | 19.189 | 85125.0 / 3.42 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 133.3 | 63.17 | 99.5 | 18.778 | 79659.9 / 3.69 | - | - | - | - |
| `meow_tproxy_vless_tls` | 28.5 | 44.78 | 53.86 | 18.965 | 84959.0 / 3.38 | - | - | - | - |
| `meow_tun_system_vless_tls` | 29.3 | 46.22 | 60.0 | 14.46 | 73693.2 / 3.2 | - | - | - | - |
| `honk_vless_vision` | 85.0 | 55.23 | 57.27 | 21.319 | 81666.3 / 3.43 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 147.2 | 66.01 | 110.7 | 18.696 | 84451.9 / 3.49 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 119.6 | 62.31 | 104.97 | 18.627 | 80085.4 / 3.71 | - | - | - | - |
| `meow_tproxy_vless_vision` | 29.4 | 44.78 | 55.89 | 20.165 | 85522.1 / 3.4 | - | - | - | - |
| `meow_tun_system_vless_vision` | 28.8 | 43.99 | 61.02 | 14.447 | 73194.1 / 3.29 | - | - | - | - |
| `honk_ss_aead` | 85.4 | 45.78 | 45.78 | 25.228 | 86466.5 / 3.25 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 146.6 | 64.76 | 88.01 | 20.866 | 86051.6 / 3.26 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 131.6 | 62.71 | 80.44 | 20.006 | 81144.0 / 3.56 | - | - | - | - |
| `meow_tproxy_ss_aead` | 24.2 | 43.21 | 64.68 | 23.181 | 89241.5 / 3.23 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.1 | 44.63 | 66.72 | 17.555 | 75102.8 / 3.14 | - | - | - | - |
| `honk_snell_v6` | 86.4 | 46.59 | 52.94 | 21.415 | 61346.2 / 4.32 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 148.6 | 65.74 | 87.13 | 15.517 | 57416.3 / 5.28 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 145.5 | 62.85 | 77.16 | 15.232 | 55052.0 / 5.46 | - | - | - | - |
| `meow_tproxy_snell_v6` | 24.0 | 43.51 | 62.32 | 14.089 | 56596.2 / 4.76 | - | - | - | - |
| `meow_tun_system_snell_v6` | 24.2 | 44.95 | 69.16 | 11.784 | 52010.1 / 4.6 | - | - | - | - |
| `honk_hy2` | 85.1 | 41.46 | 44.73 | 4.147 | 78695.9 / 3.2 | - | - | - | - |
| `singbox_ebpf_hy2` | 149.1 | 67.88 | 113.38 | 2.442 | 73997.6 / 3.49 | - | - | - | - |
| `singbox_tun_go_hy2` | 135.5 | 65.44 | 101.46 | 3.296 | 71074.4 / 3.72 | - | - | - | - |
| `meow_tproxy_hy2` | 27.6 | 44.17 | 59.13 | 2.957 | 69969.3 / 3.76 | - | - | - | - |
| `meow_tun_system_hy2` | 26.4 | 45.48 | 57.46 | 3.06 | 59596.8 / 4.04 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 132.25G / 188.2k / 46.7M | 64.06G / 122.8k / 116.4M | 63.51G / 114.7k / 84.8M | 61.87G / 126.3k / 49.5M | 27.13G / 102.9k / 66.0M |
| **VLESS+TLS** | 23.01G / 85.9k / 45.4M | 19.19G / 85.1k / 104.7M | 18.78G / 79.7k / 99.5M | 18.96G / 85.0k / 53.9M | 14.46G / 73.7k / 60.0M |
| **VLESS+Vision** | 21.32G / 81.7k / 57.3M | 18.70G / 84.5k / 110.7M | 18.63G / 80.1k / 105.0M | 20.16G / 85.5k / 55.9M | 14.45G / 73.2k / 61.0M |
| **SS AEAD** | 25.23G / 86.5k / 45.8M | 20.87G / 86.1k / 88.0M | 20.01G / 81.1k / 80.4M | 23.18G / 89.2k / 64.7M | 17.55G / 75.1k / 66.7M |
| **Snell v6** | 21.41G / 61.3k / 52.9M | 15.52G / 57.4k / 87.1M | 15.23G / 55.1k / 77.2M | 14.09G / 56.6k / 62.3M | 11.78G / 52.0k / 69.2M |
| **Hysteria2** | 4.15G / 78.7k / 44.7M | 2.44G / 74.0k / 113.4M | 3.30G / 71.1k / 101.5M | 2.96G / 70.0k / 59.1M | 3.06G / 59.6k / 57.5M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +106.4% (honk better) | +53.2% (honk better) | -59.8% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +106.6% (honk better) | +51.3% (honk better) | -61.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +108.2% (honk better) | +64.0% (honk better) | -44.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +19.9% (honk better) | +0.9% (honk better) | -56.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +22.5% (honk better) | +7.9% (honk better) | -54.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +14.0% (honk better) | -3.3% (sing-box better) | -48.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +14.5% (honk better) | +2.0% (honk better) | -45.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +20.9% (honk better) | +0.5% (honk better) | -48.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +26.1% (honk better) | +6.6% (honk better) | -43.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +38.0% (honk better) | +6.8% (honk better) | -39.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +40.6% (honk better) | +11.4% (honk better) | -31.4% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +69.8% (honk better) | +6.3% (honk better) | -60.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +25.8% (honk better) | +10.7% (honk better) | -55.9% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +113.8% (honk better) | +49.0% (honk better) | -5.7% (honk better) |
| Direct (honk eBPF vs meow-rs TUN system) | +387.4% (honk better) | +82.9% (honk better) | -29.2% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +21.3% (honk better) | +1.1% (honk better) | -15.7% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +59.1% (honk better) | +16.6% (honk better) | -24.3% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +5.7% (honk better) | -4.5% (meow-rs better) | +2.5% (meow-rs better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +47.6% (honk better) | +11.6% (honk better) | -6.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +8.8% (honk better) | -3.1% (meow-rs better) | -29.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +43.7% (honk better) | +15.1% (honk better) | -31.4% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +52.0% (honk better) | +8.4% (honk better) | -15.1% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +81.7% (honk better) | +18.0% (honk better) | -23.5% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +40.2% (honk better) | +12.5% (honk better) | -24.4% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +35.5% (honk better) | +32.0% (honk better) | -22.2% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 166
  bar [132.248, 64.065, 64.0, 63.512, 61.865, 27.132, 23.007, 19.189, 18.778, 18.965, 14.46, 21.319, 18.696, 18.627, 20.165, 14.447, 25.228, 20.866, 20.006, 23.181, 17.555, 21.415, 15.517, 15.232, 14.089, 11.784, 4.147, 2.442, 3.296, 2.957, 3.06]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 151
  bar [46.73, 116.36, 121.37, 84.85, 49.55, 65.99, 45.43, 104.67, 99.5, 53.86, 60.0, 57.27, 110.7, 104.97, 55.89, 61.02, 45.78, 88.01, 80.44, 64.68, 66.72, 52.94, 87.13, 77.16, 62.32, 69.16, 44.73, 113.38, 101.46, 59.13, 57.46]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 225803
  bar [188169.4, 122830.0, 124379.1, 114707.4, 126268.1, 102900.1, 85922.2, 85125.0, 79659.9, 84959.0, 73693.2, 81666.3, 84451.9, 80085.4, 85522.1, 73194.1, 86466.5, 86051.6, 81144.0, 89241.5, 75102.8, 61346.2, 57416.3, 55052.0, 56596.2, 52010.1, 78695.9, 73997.6, 71074.4, 69969.3, 59596.8]
```
