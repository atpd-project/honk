# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.45 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 92.7 | 42.26 | 43.89 | 120.445 | 218670.0 / 2.41 | 24525.2 | 52079.4 / 0.938 | 48023.8 (1.013) | 35.38 |
| `singbox_ebpf_socket_assign_direct` | 157.5 | 65.7 | 105.26 | 79.021 | 127497.1 / 2.84 | 7164.8 | 38240.2 / 1.478 | 38860.8 (1.212) | 95.62 |
| `singbox_ebpf_packet_rewrite_direct` | 139.3 | 64.2 | 111.99 | 81.838 | 131219.6 / 2.81 | 8455.6 | 36848.8 / 1.445 | 43926.3 (1.108) | 98.52 |
| `singbox_tun_go_direct` | 181.5 | 62.42 | 88.69 | 83.673 | 118716.1 / 2.86 | 5949.7 | 42006.4 / 1.15 | 35474.4 (0.799) | 88.69 |
| `honk_vless_tls` | 94.9 | 46.2 | 55.18 | 20.507 | 77808.8 / 3.76 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 154.4 | 66.79 | 102.57 | 19.062 | 81401.4 / 3.85 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 124.7 | 63.33 | 100.99 | 18.507 | 76855.0 / 4.07 | - | - | - | - |
| `honk_ss_aead` | 106.0 | 44.73 | 52.75 | 20.976 | 81618.9 / 3.59 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 151.6 | 66.05 | 82.95 | 18.815 | 81124.5 / 3.74 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 124.2 | 62.12 | 80.41 | 18.053 | 76636.8 / 3.96 | - | - | - | - |
| `honk_snell_v6` | 103.9 | 46.31 | 52.74 | 16.296 | 55085.1 / 5.38 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 152.2 | 65.87 | 80.99 | 11.914 | 54405.6 / 5.95 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 137.0 | 63.73 | 78.58 | 11.738 | 52483.4 / 6.15 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +52.4% (honk better) | +71.5% (honk better) | -58.3% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +47.2% (honk better) | +66.6% (honk better) | -60.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +43.9% (honk better) | +84.2% (honk better) | -50.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +7.6% (honk better) | -4.4% (sing-box better) | -46.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +10.8% (honk better) | +1.2% (honk better) | -45.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +11.5% (honk better) | +0.6% (honk better) | -36.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +16.2% (honk better) | +6.5% (honk better) | -34.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +36.8% (honk better) | +1.2% (honk better) | -34.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +38.8% (honk better) | +5.0% (honk better) | -32.9% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 151
  bar [120.445, 79.021, 81.838, 83.673, 20.507, 19.062, 18.507, 20.976, 18.815, 18.053, 16.296, 11.914, 11.738]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 139
  bar [43.89, 105.26, 111.99, 88.69, 55.18, 102.57, 100.99, 52.75, 82.95, 80.41, 52.74, 80.99, 78.58]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 262404
  bar [218670.0, 127497.1, 131219.6, 118716.1, 77808.8, 81401.4, 76855.0, 81618.9, 81124.5, 76636.8, 55085.1, 54405.6, 52483.4]
```
