# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `29.79 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-0a65327`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 94.9 | 42.54 | 44.82 | 125.742 | 220423.3 / 2.9 | 28271.6 | 52230.8 / 0.945 | 51191.3 (0.941) | 40.55 |
| `singbox_ebpf_socket_assign_direct` | 151.0 | 65.5 | 105.43 | 83.374 | 129452.6 / 2.71 | 8849.4 | 38070.8 / 1.426 | 39624.1 (1.221) | 97.75 |
| `singbox_ebpf_packet_rewrite_direct` | 177.6 | 65.44 | 113.41 | 82.646 | 132484.4 / 2.69 | 8013.0 | 38027.2 / 1.433 | 44564.6 (1.103) | 105.04 |
| `singbox_tun_go_direct` | 193.3 | 62.97 | 86.57 | 78.626 | 119796.9 / 2.98 | 6731.7 | 42617.2 / 1.135 | 36029.2 (0.788) | 86.57 |
| `honk_vless_tls` | 95.5 | 45.96 | 57.02 | 20.301 | 76670.5 / 3.87 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.3 | 66.5 | 105.21 | 18.629 | 77961.1 / 4.22 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 141.8 | 63.27 | 99.36 | 18.47 | 77579.5 / 4.06 | - | - | - | - |
| `honk_ss_aead` | 90.6 | 44.43 | 52.4 | 19.195 | 74744.7 / 3.88 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 147.5 | 66.63 | 83.75 | 18.179 | 80314.9 / 3.84 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 122.9 | 63.21 | 80.82 | 16.029 | 73272.7 / 4.16 | - | - | - | - |
| `honk_snell_v6` | 103.0 | 45.29 | 52.21 | 15.211 | 53468.4 / 5.54 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 154.9 | 67.24 | 81.31 | 11.692 | 54222.1 / 5.98 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 137.3 | 64.04 | 78.64 | 11.217 | 50545.6 / 6.55 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +50.8% (honk better) | +70.3% (honk better) | -57.5% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +52.1% (honk better) | +66.4% (honk better) | -60.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +59.9% (honk better) | +84.0% (honk better) | -48.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +9.0% (honk better) | -1.7% (sing-box better) | -45.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +9.9% (honk better) | -1.2% (sing-box better) | -42.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +5.6% (honk better) | -6.9% (sing-box better) | -37.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +19.8% (honk better) | +2.0% (honk better) | -35.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +30.1% (honk better) | -1.4% (sing-box better) | -35.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +35.6% (honk better) | +5.8% (honk better) | -33.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 158
  bar [125.742, 83.374, 82.646, 78.626, 20.301, 18.629, 18.47, 19.195, 18.179, 16.029, 15.211, 11.692, 11.217]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 141
  bar [44.82, 105.43, 113.41, 86.57, 57.02, 105.21, 99.36, 52.4, 83.75, 80.82, 52.21, 81.31, 78.64]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 264507
  bar [220423.3, 129452.6, 132484.4, 119796.9, 76670.5, 77961.1, 77579.5, 74744.7, 80314.9, 73272.7, 53468.4, 54222.1, 50545.6]
```
