# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.28 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 89.9 | 42.26 | 44.02 | 122.005 | 218594.6 / 3.13 | 24371.0 | 51268.5 / 0.96 | 46674.2 (0.979) | 39.06 |
| `singbox_ebpf_socket_assign_direct` | 152.8 | 63.71 | 102.91 | 63.688 | 126268.0 / 2.91 | 8541.7 | 37223.0 / 1.496 | 38805.2 (1.17) | 95.86 |
| `singbox_ebpf_packet_rewrite_direct` | 136.6 | 62.84 | 110.95 | 64.419 | 128972.6 / 2.8 | 8142.6 | 36401.1 / 1.488 | 43355.5 (1.099) | 98.95 |
| `singbox_tun_go_direct` | 195.5 | 61.92 | 86.11 | 62.804 | 118334.9 / 2.98 | 6128.2 | 40955.8 / 1.166 | 35503.1 (0.814) | 86.11 |
| `honk_vless_tls` | 112.8 | 46.63 | 59.79 | 21.097 | 87887.6 / 3.29 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 154.0 | 64.84 | 106.09 | 19.041 | 87219.1 / 3.46 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 138.1 | 61.23 | 101.38 | 19.285 | 82364.6 / 3.75 | - | - | - | - |
| `honk_ss_aead` | 89.2 | 44.85 | 55.04 | 25.833 | 88946.7 / 3.13 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 165.0 | 64.21 | 81.9 | 20.682 | 87558.9 / 3.36 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 137.1 | 61.04 | 78.2 | 20.867 | 82774.2 / 3.59 | - | - | - | - |
| `honk_snell_v6` | 88.5 | 46.36 | 53.25 | 22.094 | 59427.9 / 4.47 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 151.9 | 65.26 | 80.33 | 15.476 | 57838.2 / 5.2 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 140.6 | 61.6 | 76.69 | 15.502 | 55711.3 / 5.42 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +91.6% (honk better) | +73.1% (honk better) | -57.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +89.4% (honk better) | +69.5% (honk better) | -60.3% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +94.3% (honk better) | +84.7% (honk better) | -48.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +10.8% (honk better) | +0.8% (honk better) | -43.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +9.4% (honk better) | +6.7% (honk better) | -41.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +24.9% (honk better) | +1.6% (honk better) | -32.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +23.8% (honk better) | +7.5% (honk better) | -29.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +42.8% (honk better) | +2.7% (honk better) | -33.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +42.5% (honk better) | +6.7% (honk better) | -30.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 153
  bar [122.005, 63.688, 64.419, 62.804, 21.097, 19.041, 19.285, 25.833, 20.682, 20.867, 22.094, 15.476, 15.502]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 138
  bar [44.02, 102.91, 110.95, 86.11, 59.79, 106.09, 101.38, 55.04, 81.9, 78.2, 53.25, 80.33, 76.69]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 262313
  bar [218594.6, 126268.0, 128972.6, 118334.9, 87887.6, 87219.1, 82364.6, 88946.7, 87558.9, 82774.2, 59427.9, 57838.2, 55711.3]
```
