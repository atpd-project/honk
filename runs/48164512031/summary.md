# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.41 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-0a65327`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 95.5 | 42.28 | 44.48 | 127.408 | 214122.6 / 2.92 | 25247.0 | 52852.8 / 0.937 | 52817.8 (0.936) | 39.53 |
| `singbox_ebpf_socket_assign_direct` | 150.9 | 64.95 | 104.45 | 81.072 | 131804.5 / 2.69 | 7871.8 | 38799.7 / 1.415 | 39772.5 (1.176) | 96.04 |
| `singbox_ebpf_packet_rewrite_direct` | 138.9 | 64.11 | 111.21 | 84.388 | 133700.0 / 2.75 | 8863.1 | 38352.7 / 1.451 | 44507.7 (1.113) | 98.9 |
| `singbox_tun_go_direct` | 194.4 | 62.75 | 86.36 | 82.251 | 121658.1 / 2.87 | 6174.6 | 43365.1 / 1.122 | 36205.9 (0.756) | 86.36 |
| `honk_vless_tls` | 104.7 | 46.19 | 58.5 | 20.039 | 79303.1 / 3.73 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 167.5 | 67.31 | 107.04 | 18.352 | 82566.9 / 3.87 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 125.8 | 63.58 | 104.05 | 17.83 | 77934.0 / 4.08 | - | - | - | - |
| `honk_ss_aead` | 105.1 | 44.46 | 51.63 | 19.786 | 82962.4 / 3.49 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 152.3 | 66.41 | 84.65 | 17.755 | 82070.4 / 3.76 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 153.6 | 63.84 | 81.74 | 17.595 | 77515.3 / 3.93 | - | - | - | - |
| `honk_snell_v6` | 107.1 | 46.05 | 52.71 | 15.969 | 55229.4 / 5.38 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 151.9 | 65.85 | 80.69 | 11.771 | 54986.4 / 5.88 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 124.6 | 63.48 | 78.74 | 11.745 | 52790.0 / 6.19 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +57.2% (honk better) | +62.5% (honk better) | -57.4% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +51.0% (honk better) | +60.2% (honk better) | -60.0% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +54.9% (honk better) | +76.0% (honk better) | -48.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +9.2% (honk better) | -4.0% (sing-box better) | -45.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +12.4% (honk better) | +1.8% (honk better) | -43.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +11.4% (honk better) | +1.1% (honk better) | -39.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +12.5% (honk better) | +7.0% (honk better) | -36.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +35.7% (honk better) | +0.4% (honk better) | -34.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +36.0% (honk better) | +4.6% (honk better) | -33.1% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 160
  bar [127.408, 81.072, 84.388, 82.251, 20.039, 18.352, 17.83, 19.786, 17.755, 17.595, 15.969, 11.771, 11.745]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 139
  bar [44.48, 104.45, 111.21, 86.36, 58.5, 107.04, 104.05, 51.63, 84.65, 81.74, 52.71, 80.69, 78.74]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 256947
  bar [214122.6, 131804.5, 133700.0, 121658.1, 79303.1, 82566.9, 77934.0, 82962.4, 82070.4, 77515.3, 55229.4, 54986.4, 52790.0]
```
