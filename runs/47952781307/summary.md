# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.27 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-0a65327`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 95.0 | 43.13 | 45.21 | 122.435 | 220323.7 / 2.94 | 27059.0 | 52821.0 / 0.931 | 51703.9 (0.975) | 40.16 |
| `singbox_ebpf_socket_assign_direct` | 154.3 | 63.29 | 104.91 | 64.977 | 130167.1 / 2.74 | 7771.3 | 38600.9 / 1.454 | 38734.7 (1.208) | 93.8 |
| `singbox_ebpf_packet_rewrite_direct` | 139.6 | 62.81 | 108.11 | 64.716 | 132643.6 / 2.76 | 7836.9 | 37987.5 / 1.433 | 44074.0 (1.099) | 99.44 |
| `singbox_tun_go_direct` | 196.2 | 60.92 | 84.05 | 62.116 | 120108.5 / 2.93 | 6380.5 | 43017.0 / 1.141 | 35995.3 (0.825) | 84.05 |
| `honk_vless_tls` | 104.2 | 47.22 | 58.66 | 19.138 | 78060.7 / 3.79 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 155.5 | 65.92 | 105.3 | 18.042 | 81331.2 / 3.87 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 127.0 | 62.44 | 103.91 | 17.682 | 77599.8 / 4.07 | - | - | - | - |
| `honk_ss_aead` | 102.5 | 44.08 | 50.65 | 19.804 | 82728.7 / 3.54 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 151.0 | 65.2 | 82.49 | 17.424 | 81416.4 / 3.71 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 124.0 | 61.41 | 79.15 | 16.992 | 76678.6 / 3.96 | - | - | - | - |
| `honk_snell_v6` | 98.7 | 45.46 | 51.14 | 15.371 | 55110.0 / 5.44 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 153.6 | 64.15 | 79.39 | 11.776 | 54728.8 / 5.91 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 139.7 | 61.47 | 75.74 | 11.603 | 52458.4 / 6.09 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +88.4% (honk better) | +69.3% (honk better) | -56.9% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +89.2% (honk better) | +66.1% (honk better) | -58.2% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +97.1% (honk better) | +83.4% (honk better) | -46.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +6.1% (honk better) | -4.0% (sing-box better) | -44.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +8.2% (honk better) | +0.6% (honk better) | -43.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +13.7% (honk better) | +1.6% (honk better) | -38.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +16.5% (honk better) | +7.9% (honk better) | -36.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +30.5% (honk better) | +0.7% (honk better) | -35.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +32.5% (honk better) | +5.1% (honk better) | -32.5% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 154
  bar [122.435, 64.977, 64.716, 62.116, 19.138, 18.042, 17.682, 19.804, 17.424, 16.992, 15.371, 11.776, 11.603]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 135
  bar [45.21, 104.91, 108.11, 84.05, 58.66, 105.3, 103.91, 50.65, 82.49, 79.15, 51.14, 79.39, 75.74]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 264388
  bar [220323.7, 130167.1, 132643.6, 120108.5, 78060.7, 81331.2, 77599.8, 82728.7, 81416.4, 76678.6, 55110.0, 54728.8, 52458.4]
```
