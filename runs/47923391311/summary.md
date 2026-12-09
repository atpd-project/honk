# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `29.79 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-0a65327`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 97.0 | 42.09 | 43.5 | 123.666 | 217667.5 / 2.38 | 22556.3 | 51789.6 / 0.952 | 48460.8 (0.965) | 35.34 |
| `singbox_ebpf_socket_assign_direct` | 152.7 | 65.84 | 107.84 | 82.851 | 129301.5 / 2.79 | 8250.4 | 37435.2 / 1.432 | 38463.2 (1.199) | 98.29 |
| `singbox_ebpf_packet_rewrite_direct` | 140.4 | 64.89 | 110.17 | 89.614 | 133017.1 / 2.76 | 7998.1 | 37439.7 / 1.428 | 43175.9 (1.12) | 101.03 |
| `singbox_tun_go_direct` | 180.7 | 62.56 | 88.05 | 83.681 | 119179.1 / 2.95 | 6011.3 | 41775.9 / 1.153 | 35500.8 (0.8) | 88.05 |
| `honk_vless_tls` | 109.9 | 45.7 | 56.41 | 20.868 | 76609.2 / 3.87 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 152.0 | 66.23 | 102.94 | 19.325 | 82241.3 / 3.77 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 124.5 | 63.94 | 103.34 | 18.982 | 77384.1 / 4.05 | - | - | - | - |
| `honk_ss_aead` | 89.7 | 44.5 | 51.91 | 20.58 | 79290.0 / 3.62 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 138.8 | 66.33 | 85.3 | 17.817 | 80836.7 / 3.77 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 109.9 | 63.1 | 80.63 | 18.509 | 77459.0 / 3.92 | - | - | - | - |
| `honk_snell_v6` | 104.6 | 45.04 | 53.11 | 15.76 | 54111.4 / 5.38 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 165.7 | 66.86 | 81.65 | 11.552 | 53950.4 / 6.09 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 112.0 | 63.53 | 78.92 | 11.617 | 51887.6 / 6.27 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +49.3% (honk better) | +68.3% (honk better) | -59.7% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +38.0% (honk better) | +63.6% (honk better) | -60.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +47.8% (honk better) | +82.6% (honk better) | -50.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +8.0% (honk better) | -6.8% (sing-box better) | -45.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +9.9% (honk better) | -1.0% (sing-box better) | -45.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +15.5% (honk better) | -1.9% (sing-box better) | -39.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +11.2% (honk better) | +2.4% (honk better) | -35.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +36.4% (honk better) | +0.3% (honk better) | -35.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +35.7% (honk better) | +4.3% (honk better) | -32.7% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 155
  bar [123.666, 82.851, 89.614, 83.681, 20.868, 19.325, 18.982, 20.58, 17.817, 18.509, 15.76, 11.552, 11.617]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 137
  bar [43.5, 107.84, 110.17, 88.05, 56.41, 102.94, 103.34, 51.91, 85.3, 80.63, 53.11, 81.65, 78.92]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 261201
  bar [217667.5, 129301.5, 133017.1, 119179.1, 76609.2, 82241.3, 77384.1, 79290.0, 80836.7, 77459.0, 54111.4, 53950.4, 51887.6]
```
