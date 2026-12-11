# honk vs sing-box vs meow-rs Benchmark Comparison

- **honk-core binary**: `31.31 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`) | **meow binary**: `18.06 MiB` (`Meow Meta 0.31.0`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 88.1 | 48.9 | 48.91 | 126.664 | 191407.4 / 2.84 | 30592.0 | 57474.8 / 0.816 | 73815.0 (0.694) | 37.93 |
| `singbox_ebpf_socket_assign_direct` | 147.5 | 64.95 | 116.06 | 68.24 | 121694.1 / 2.88 | 8091.6 | 71051.9 / 1.012 | 36669.2 (1.086) | 105.79 |
| `singbox_ebpf_packet_rewrite_direct` | 134.4 | 63.55 | 119.76 | 67.324 | 123935.8 / 2.85 | 9455.4 | 75162.4 / 1.005 | 40927.3 (1.02) | 111.8 |
| `singbox_tun_go_direct` | 191.6 | 61.43 | 85.0 | 65.417 | 112757.0 / 3.03 | 6082.4 | 69542.9 / 1.12 | 36238.1 (0.774) | 85.0 |
| `meow_tproxy_direct` | 25.5 | 43.01 | 48.8 | 64.498 | 124363.7 / 2.45 | 18088.8 | 57580.9 / 0.909 | 82401.3 (0.478) | 46.65 |
| `meow_tun_system_direct` | 24.5 | 44.48 | 65.36 | 26.6 | 101874.0 / 2.82 | 4610.8 | 57420.9 / 0.907 | 69892.9 (0.907) | 65.36 |
| `honk_vless_tls` | 103.1 | 44.41 | 55.18 | 23.149 | 85416.6 / 3.48 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 148.1 | 65.58 | 106.23 | 19.662 | 84030.9 / 3.46 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 148.2 | 63.24 | 104.59 | 18.522 | 78759.7 / 3.72 | - | - | - | - |
| `meow_tproxy_vless_tls` | 29.4 | 44.78 | 55.77 | 19.269 | 83952.7 / 3.4 | - | - | - | - |
| `meow_tun_system_vless_tls` | 28.2 | 46.22 | 61.55 | 14.391 | 72564.1 / 3.32 | - | - | - | - |
| `honk_vless_vision` | 85.6 | 57.81 | 62.79 | 21.419 | 80232.5 / 3.42 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 147.2 | 66.48 | 111.35 | 18.503 | 82977.6 / 3.54 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 134.4 | 62.87 | 106.45 | 18.034 | 78753.4 / 3.76 | - | - | - | - |
| `meow_tproxy_vless_vision` | 28.4 | 44.79 | 53.75 | 20.059 | 84421.3 / 3.44 | - | - | - | - |
| `meow_tun_system_vless_vision` | 28.6 | 46.21 | 59.49 | 14.907 | 72748.5 / 3.31 | - | - | - | - |
| `honk_ss_aead` | 89.5 | 49.63 | 49.63 | 25.434 | 85074.1 / 3.28 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 146.9 | 65.57 | 89.54 | 20.624 | 84389.4 / 3.37 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 133.7 | 62.58 | 78.86 | 20.051 | 80053.7 / 3.63 | - | - | - | - |
| `meow_tproxy_ss_aead` | 24.0 | 43.21 | 63.17 | 23.646 | 87829.2 / 3.18 | - | - | - | - |
| `meow_tun_system_ss_aead` | 24.3 | 44.64 | 69.44 | 17.99 | 75358.3 / 3.1 | - | - | - | - |
| `honk_snell_v6` | 88.9 | 49.35 | 50.17 | 21.978 | 61759.6 / 4.29 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 146.4 | 66.17 | 86.01 | 15.815 | 57215.6 / 5.26 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 146.8 | 62.53 | 77.04 | 15.616 | 55107.9 / 5.47 | - | - | - | - |
| `meow_tproxy_snell_v6` | 24.0 | 43.51 | 63.09 | 14.356 | 56769.4 / 4.83 | - | - | - | - |
| `meow_tun_system_snell_v6` | 23.8 | 42.94 | 69.13 | 11.964 | 52046.6 / 4.61 | - | - | - | - |
| `honk_hy2` | 86.3 | 58.43 | 58.43 | 3.75 | 78185.3 / 3.19 | - | - | - | - |
| `singbox_ebpf_hy2` | 163.4 | 68.7 | 116.39 | 2.399 | 74187.1 / 3.42 | - | - | - | - |
| `singbox_tun_go_hy2` | 135.3 | 64.5 | 99.23 | 2.786 | 71336.8 / 3.69 | - | - | - | - |
| `meow_tproxy_hy2` | 25.4 | 44.18 | 60.27 | 2.943 | 69852.9 / 3.73 | - | - | - | - |
| `meow_tun_system_hy2` | 26.0 | 45.59 | 66.06 | 3.108 | 60677.7 / 3.9 | - | - | - | - |

## 3-Engine Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `meow-rs` TProxy | `meow-rs` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 126.66G / 191.4k / 48.9M | 68.24G / 121.7k / 116.1M | 65.42G / 112.8k / 85.0M | 64.50G / 124.4k / 48.8M | 26.60G / 101.9k / 65.4M |
| **VLESS+TLS** | 23.15G / 85.4k / 55.2M | 19.66G / 84.0k / 106.2M | 18.52G / 78.8k / 104.6M | 19.27G / 84.0k / 55.8M | 14.39G / 72.6k / 61.5M |
| **VLESS+Vision** | 21.42G / 80.2k / 62.8M | 18.50G / 83.0k / 111.3M | 18.03G / 78.8k / 106.5M | 20.06G / 84.4k / 53.8M | 14.91G / 72.7k / 59.5M |
| **SS AEAD** | 25.43G / 85.1k / 49.6M | 20.62G / 84.4k / 89.5M | 20.05G / 80.1k / 78.9M | 23.65G / 87.8k / 63.2M | 17.99G / 75.4k / 69.4M |
| **Snell v6** | 21.98G / 61.8k / 50.2M | 15.81G / 57.2k / 86.0M | 15.62G / 55.1k / 77.0M | 14.36G / 56.8k / 63.1M | 11.96G / 52.0k / 69.1M |
| **Hysteria2** | 3.75G / 78.2k / 58.4M | 2.40G / 74.2k / 116.4M | 2.79G / 71.3k / 99.2M | 2.94G / 69.9k / 60.3M | 3.11G / 60.7k / 66.1M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +85.6% (honk better) | +57.3% (honk better) | -57.9% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +88.1% (honk better) | +54.4% (honk better) | -59.2% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +93.6% (honk better) | +69.8% (honk better) | -42.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +17.7% (honk better) | +1.6% (honk better) | -48.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +25.0% (honk better) | +8.5% (honk better) | -47.2% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +15.8% (honk better) | -3.3% (sing-box better) | -43.6% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +18.8% (honk better) | +1.9% (honk better) | -41.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +23.3% (honk better) | +0.8% (honk better) | -44.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +26.8% (honk better) | +6.3% (honk better) | -37.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +39.0% (honk better) | +7.9% (honk better) | -41.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +40.7% (honk better) | +12.1% (honk better) | -34.9% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +56.3% (honk better) | +5.4% (honk better) | -49.8% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +34.6% (honk better) | +9.6% (honk better) | -41.1% (honk better) |
| Direct (honk eBPF vs meow-rs TProxy) | +96.4% (honk better) | +53.9% (honk better) | +0.2% (meow-rs better) |
| Direct (honk eBPF vs meow-rs TUN system) | +376.2% (honk better) | +87.9% (honk better) | -25.2% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TProxy) | +20.1% (honk better) | +1.7% (honk better) | -1.1% (honk better) |
| VLESS+TLS (honk eBPF vs meow-rs TUN system) | +60.9% (honk better) | +17.7% (honk better) | -10.3% (honk better) |
| VLESS+Vision (honk eBPF vs meow-rs TProxy) | +6.8% (honk better) | -5.0% (meow-rs better) | +16.8% (meow-rs better) |
| VLESS+Vision (honk eBPF vs meow-rs TUN system) | +43.7% (honk better) | +10.3% (honk better) | +5.5% (meow-rs better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TProxy) | +7.6% (honk better) | -3.1% (meow-rs better) | -21.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs meow-rs TUN system) | +41.4% (honk better) | +12.9% (honk better) | -28.5% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TProxy) | +53.1% (honk better) | +8.8% (honk better) | -20.5% (honk better) |
| Snell v6 (honk eBPF vs meow-rs TUN system) | +83.7% (honk better) | +18.7% (honk better) | -27.4% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TProxy) | +27.4% (honk better) | +11.9% (honk better) | -3.1% (honk better) |
| Hysteria2 (honk eBPF vs meow-rs TUN system) | +20.7% (honk better) | +28.9% (honk better) | -11.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Gbps" 0 --> 159
  bar [126.664, 68.24, 67.324, 65.417, 64.498, 26.6, 23.149, 19.662, 18.522, 19.269, 14.391, 21.419, 18.503, 18.034, 20.059, 14.907, 25.434, 20.624, 20.051, 23.646, 17.99, 21.978, 15.815, 15.616, 14.356, 11.964, 3.75, 2.399, 2.786, 2.943, 3.108]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "MiB" 0 --> 149
  bar [48.91, 116.06, 119.76, 85.0, 48.8, 65.36, 55.18, 106.23, 104.59, 55.77, 61.55, 62.79, 111.35, 106.45, 53.75, 59.49, 49.63, 89.54, 78.86, 63.17, 69.44, 50.17, 86.01, 77.04, 63.09, 69.13, 58.43, 116.39, 99.23, 60.27, 66.06]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "meow tp direct", "meow tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "meow tp vless", "meow tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "meow tp vision", "meow tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "meow tp ss", "meow tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "meow tp snell6", "meow tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "meow tp hy2", "meow tun hy2"]
  y-axis "Req/sec" 0 --> 229688
  bar [191407.4, 121694.1, 123935.8, 112757.0, 124363.7, 101874.0, 85416.6, 84030.9, 78759.7, 83952.7, 72564.1, 80232.5, 82977.6, 78753.4, 84421.3, 72748.5, 85074.1, 84389.4, 80053.7, 87829.2, 75358.3, 61759.6, 57215.6, 55107.9, 56769.4, 52046.6, 78185.3, 74187.1, 71336.8, 69852.9, 60677.7]
```
