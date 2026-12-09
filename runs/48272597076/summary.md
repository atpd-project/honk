# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.53 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 103.1 | 43.14 | 44.96 | 123.078 | 213878.3 / 2.47 | 28481.1 | 50907.0 / 0.968 | 49201.6 (1.009) | 39.84 |
| `singbox_ebpf_socket_assign_direct` | 170.8 | 66.33 | 107.53 | 73.75 | 126134.0 / 2.9 | 8322.5 | 37521.2 / 1.509 | 38243.7 (1.269) | 96.82 |
| `singbox_ebpf_packet_rewrite_direct` | 154.8 | 64.78 | 112.08 | 74.294 | 129375.6 / 2.87 | 8226.9 | 37318.2 / 1.498 | 41878.9 (1.189) | 101.78 |
| `singbox_tun_go_direct` | 174.3 | 63.31 | 89.31 | 69.24 | 115869.2 / 3.08 | 5846.2 | 40600.3 / 1.2 | 34661.5 (0.868) | 89.31 |
| `honk_vless_tls` | 117.7 | 46.83 | 62.37 | 17.162 | 86527.6 / 3.26 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 169.5 | 67.59 | 102.78 | 15.85 | 84185.2 / 3.65 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 130.4 | 64.27 | 106.18 | 15.426 | 79881.9 / 3.83 | - | - | - | - |
| `honk_ss_aead` | 96.7 | 44.75 | 52.04 | 19.604 | 85875.8 / 3.16 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 158.3 | 64.98 | 83.27 | 17.16 | 84062.6 / 3.55 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 134.1 | 63.79 | 83.54 | 16.78 | 79564.9 / 3.77 | - | - | - | - |
| `honk_snell_v6` | 107.5 | 46.27 | 50.36 | 17.757 | 58167.2 / 4.6 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 158.5 | 66.04 | 81.67 | 13.358 | 56243.7 / 5.49 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 129.2 | 63.1 | 77.57 | 13.114 | 54194.4 / 5.71 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +66.9% (honk better) | +69.6% (honk better) | -58.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +65.7% (honk better) | +65.3% (honk better) | -59.9% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +77.8% (honk better) | +84.6% (honk better) | -49.7% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +8.3% (honk better) | +2.8% (honk better) | -39.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +11.3% (honk better) | +8.3% (honk better) | -41.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +14.2% (honk better) | +2.2% (honk better) | -37.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +16.8% (honk better) | +7.9% (honk better) | -37.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +32.9% (honk better) | +3.4% (honk better) | -38.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +35.4% (honk better) | +7.3% (honk better) | -35.1% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 154
  bar [123.078, 73.75, 74.294, 69.24, 17.162, 15.85, 15.426, 19.604, 17.16, 16.78, 17.757, 13.358, 13.114]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 140
  bar [44.96, 107.53, 112.08, 89.31, 62.37, 102.78, 106.18, 52.04, 83.27, 83.54, 50.36, 81.67, 77.57]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 256653
  bar [213878.3, 126134.0, 129375.6, 115869.2, 86527.6, 84185.2, 79881.9, 85875.8, 84062.6, 79564.9, 58167.2, 56243.7, 54194.4]
```
