# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `29.79 MiB` | **sing-box binary**: `84.06 MiB` (`sing-box version testing-ebpf-fe3c755`)
- **Kernel**: `7.0.0-1020-azure` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 118.5 | 42.46 | 44.34 | 90.133 | 106375.6 / 4.09 | 30185.3 | 25531.7 / 1.868 | 31353.9 (1.096) | 35.44 |
| `singbox_ebpf_socket_assign_direct` | 201.5 | 65.35 | 104.87 | 61.833 | 70622.1 / 4.54 | 7262.5 | 22474.8 / 2.33 | 24183.5 (1.37) | 97.56 |
| `singbox_ebpf_packet_rewrite_direct` | 200.7 | 65.32 | 112.65 | 63.149 | 72415.4 / 4.48 | 6583.6 | 21129.9 / 2.388 | 27476.8 (1.272) | 104.02 |
| `singbox_tun_go_direct` | 233.4 | 62.55 | 87.84 | 57.78 | 65899.6 / 4.85 | 4757.9 | 31815.5 / 1.776 | 23372.2 (0.913) | 87.84 |
| `honk_vless_tls` | 116.1 | 45.91 | 57.34 | 13.422 | 43590.1 / 6.44 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 201.1 | 66.85 | 108.99 | 12.163 | 45885.5 / 6.28 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 140.6 | 63.38 | 102.72 | 12.689 | 43733.1 / 6.61 | - | - | - | - |
| `honk_ss_aead` | 110.9 | 44.62 | 52.41 | 12.484 | 45936.1 / 5.81 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 200.9 | 65.67 | 83.56 | 11.306 | 45130.0 / 6.1 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 123.9 | 62.85 | 81.26 | 11.46 | 42946.6 / 6.48 | - | - | - | - |
| `honk_snell_v6` | 112.8 | 45.46 | 54.27 | 9.369 | 37366.8 / 7.53 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 202.5 | 67.28 | 82.05 | 7.641 | 35914.6 / 8.2 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 141.7 | 63.54 | 77.95 | 7.619 | 34384.0 / 8.52 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +45.8% (honk better) | +50.6% (honk better) | -57.7% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +42.7% (honk better) | +46.9% (honk better) | -60.6% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +56.0% (honk better) | +61.4% (honk better) | -49.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +10.4% (honk better) | -5.0% (sing-box better) | -47.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +5.8% (honk better) | -0.3% (sing-box better) | -44.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +10.4% (honk better) | +1.8% (honk better) | -37.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +8.9% (honk better) | +7.0% (honk better) | -35.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +22.6% (honk better) | +4.0% (honk better) | -33.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +23.0% (honk better) | +8.7% (honk better) | -30.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 113
  bar [90.133, 61.833, 63.149, 57.78, 13.422, 12.163, 12.689, 12.484, 11.306, 11.46, 9.369, 7.641, 7.619]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 140
  bar [44.34, 104.87, 112.65, 87.84, 57.34, 108.99, 102.72, 52.41, 83.56, 81.26, 54.27, 82.05, 77.95]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 127650
  bar [106375.6, 70622.1, 72415.4, 65899.6, 43590.1, 45885.5, 43733.1, 45936.1, 45130.0, 42946.6, 37366.8, 35914.6, 34384.0]
```
