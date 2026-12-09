# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.53 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 83.4 | 42.5 | 44.67 | 126.124 | 220718.5 / 2.43 | 24837.0 | 52836.2 / 0.94 | 52666.4 (0.998) | 39.43 |
| `singbox_ebpf_socket_assign_direct` | 157.1 | 66.33 | 105.93 | 74.041 | 127703.1 / 2.84 | 8055.1 | 38513.8 / 1.455 | 38640.4 (1.232) | 96.76 |
| `singbox_ebpf_packet_rewrite_direct` | 149.9 | 64.99 | 110.29 | 89.656 | 134928.1 / 2.63 | 8426.0 | 38894.2 / 1.412 | 44570.5 (1.088) | 102.14 |
| `singbox_tun_go_direct` | 194.3 | 63.66 | 90.12 | 86.488 | 122472.8 / 2.85 | 5782.1 | 43346.2 / 1.089 | 35961.0 (0.784) | 90.12 |
| `honk_vless_tls` | 107.4 | 46.82 | 58.83 | 22.941 | 92005.1 / 3.08 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 164.7 | 67.36 | 109.54 | 19.965 | 89694.8 / 3.47 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 123.5 | 64.1 | 101.13 | 20.016 | 84866.8 / 3.67 | - | - | - | - |
| `honk_ss_aead` | 90.1 | 45.18 | 54.78 | 27.832 | 92431.2 / 3.02 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 149.9 | 66.93 | 85.25 | 21.486 | 90087.3 / 3.26 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 136.4 | 63.01 | 81.22 | 21.28 | 85790.7 / 3.5 | - | - | - | - |
| `honk_snell_v6` | 88.8 | 46.34 | 54.51 | 22.838 | 61201.1 / 4.34 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 150.9 | 66.06 | 80.46 | 15.945 | 59503.9 / 5.18 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 137.2 | 63.71 | 78.55 | 15.808 | 55760.2 / 5.58 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +70.3% (honk better) | +72.8% (honk better) | -57.8% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +40.7% (honk better) | +63.6% (honk better) | -59.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +45.8% (honk better) | +80.2% (honk better) | -50.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +14.9% (honk better) | +2.6% (honk better) | -46.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.6% (honk better) | +8.4% (honk better) | -41.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +29.5% (honk better) | +2.6% (honk better) | -35.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +30.8% (honk better) | +7.7% (honk better) | -32.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +43.2% (honk better) | +2.9% (honk better) | -32.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +44.5% (honk better) | +9.8% (honk better) | -30.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 158
  bar [126.124, 74.041, 89.656, 86.488, 22.941, 19.965, 20.016, 27.832, 21.486, 21.28, 22.838, 15.945, 15.808]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 137
  bar [44.67, 105.93, 110.29, 90.12, 58.83, 109.54, 101.13, 54.78, 85.25, 81.22, 54.51, 80.46, 78.55]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 264862
  bar [220718.5, 127703.1, 134928.1, 122472.8, 92005.1, 89694.8, 84866.8, 92431.2, 90087.3, 85790.7, 61201.1, 59503.9, 55760.2]
```
