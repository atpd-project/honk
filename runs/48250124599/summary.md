# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.54 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 95.6 | 41.82 | 43.38 | 126.398 | 219580.8 / 2.85 | 31526.2 | 53079.8 / 0.92 | 50132.5 (0.968) | 35.04 |
| `singbox_ebpf_socket_assign_direct` | 166.9 | 64.03 | 105.82 | 65.68 | 131368.3 / 2.72 | 8981.4 | 39761.1 / 1.418 | 39299.2 (1.145) | 100.39 |
| `singbox_ebpf_packet_rewrite_direct` | 137.6 | 62.6 | 108.71 | 67.252 | 134288.0 / 2.68 | 8837.8 | 39281.1 / 1.396 | 44570.0 (1.108) | 99.32 |
| `singbox_tun_go_direct` | 182.0 | 60.88 | 87.66 | 64.863 | 121074.6 / 2.87 | 6234.6 | 43253.6 / 1.12 | 36028.7 (0.769) | 87.66 |
| `honk_vless_tls` | 92.9 | 46.01 | 57.09 | 18.295 | 82136.5 / 3.72 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 141.2 | 65.11 | 103.98 | 18.163 | 82334.2 / 3.92 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 126.8 | 61.66 | 98.45 | 17.459 | 77491.5 / 4.03 | - | - | - | - |
| `honk_ss_aead` | 90.9 | 44.87 | 51.45 | 20.381 | 82115.1 / 3.48 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 166.6 | 64.03 | 81.42 | 17.603 | 81031.2 / 3.76 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 111.8 | 61.95 | 80.04 | 16.913 | 76816.0 / 4.03 | - | - | - | - |
| `honk_snell_v6` | 91.0 | 46.03 | 53.11 | 15.376 | 55142.8 / 5.38 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 152.7 | 64.76 | 80.16 | 11.466 | 53934.2 / 6.03 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 125.3 | 62.23 | 77.0 | 11.334 | 51976.5 / 6.27 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +92.4% (honk better) | +67.1% (honk better) | -59.0% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +87.9% (honk better) | +63.5% (honk better) | -60.1% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +94.9% (honk better) | +81.4% (honk better) | -50.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +0.7% (honk better) | -0.2% (sing-box better) | -45.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +4.8% (honk better) | +6.0% (honk better) | -42.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +15.8% (honk better) | +1.3% (honk better) | -36.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +20.5% (honk better) | +6.9% (honk better) | -35.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +34.1% (honk better) | +2.2% (honk better) | -33.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +35.7% (honk better) | +6.1% (honk better) | -31.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 158
  bar [126.398, 65.68, 67.252, 64.863, 18.295, 18.163, 17.459, 20.381, 17.603, 16.913, 15.376, 11.466, 11.334]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 135
  bar [43.38, 105.82, 108.71, 87.66, 57.09, 103.98, 98.45, 51.45, 81.42, 80.04, 53.11, 80.16, 77.0]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 263496
  bar [219580.8, 131368.3, 134288.0, 121074.6, 82136.5, 82334.2, 77491.5, 82115.1, 81031.2, 76816.0, 55142.8, 53934.2, 51976.5]
```
