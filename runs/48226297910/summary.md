# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.45 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 107.0 | 42.14 | 43.42 | 124.716 | 220998.8 / 2.76 | 24539.2 | 51443.9 / 0.947 | 50253.6 (0.989) | 39.0 |
| `singbox_ebpf_socket_assign_direct` | 152.7 | 62.92 | 101.62 | 66.419 | 129839.5 / 2.76 | 9201.1 | 38450.9 / 1.41 | 39024.0 (1.176) | 95.89 |
| `singbox_ebpf_packet_rewrite_direct` | 149.8 | 62.04 | 108.34 | 67.143 | 132712.9 / 2.7 | 8450.8 | 36437.1 / 1.449 | 43453.2 (1.138) | 98.36 |
| `singbox_tun_go_direct` | 169.6 | 61.46 | 86.89 | 63.352 | 118676.3 / 2.94 | 6289.1 | 41728.7 / 1.157 | 35538.0 (0.798) | 86.89 |
| `honk_vless_tls` | 98.8 | 46.92 | 56.78 | 19.138 | 77865.6 / 3.79 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 140.4 | 65.42 | 105.86 | 17.884 | 81061.2 / 3.91 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 129.1 | 61.87 | 99.59 | 17.457 | 77469.8 / 4.09 | - | - | - | - |
| `honk_ss_aead` | 90.1 | 44.38 | 54.6 | 19.885 | 81586.4 / 3.53 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 152.7 | 65.3 | 84.18 | 17.282 | 81560.0 / 3.71 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 139.1 | 61.07 | 78.47 | 17.189 | 76106.0 / 4.01 | - | - | - | - |
| `honk_snell_v6` | 83.6 | 45.53 | 52.21 | 15.142 | 53928.8 / 5.48 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 156.2 | 64.07 | 78.98 | 11.402 | 54104.9 / 5.99 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 139.4 | 62.34 | 77.38 | 11.42 | 52038.8 / 6.29 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +87.8% (honk better) | +70.2% (honk better) | -57.3% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +85.7% (honk better) | +66.5% (honk better) | -59.9% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +96.9% (honk better) | +86.2% (honk better) | -50.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +7.0% (honk better) | -3.9% (sing-box better) | -46.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +9.6% (honk better) | +0.5% (honk better) | -43.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +15.1% (honk better) | +0.0% (honk better) | -35.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +15.7% (honk better) | +7.2% (honk better) | -30.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +32.8% (honk better) | -0.3% (sing-box better) | -33.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +32.6% (honk better) | +3.6% (honk better) | -32.5% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 156
  bar [124.716, 66.419, 67.143, 63.352, 19.138, 17.884, 17.457, 19.885, 17.282, 17.189, 15.142, 11.402, 11.42]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 135
  bar [43.42, 101.62, 108.34, 86.89, 56.78, 105.86, 99.59, 54.6, 84.18, 78.47, 52.21, 78.98, 77.38]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 265198
  bar [220998.8, 129839.5, 132712.9, 118676.3, 77865.6, 81061.2, 77469.8, 81586.4, 81560.0, 76106.0, 53928.8, 54104.9, 52038.8]
```
