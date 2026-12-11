# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.38 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 94.8 | 47.79 | 47.85 | 120.763 | 211829.2 / 2.83 | 31783.1 | 50749.8 / 0.971 | 49448.2 (0.963) | 37.11 |
| `singbox_ebpf_socket_assign_direct` | 157.2 | 66.37 | 105.34 | 73.853 | 125106.1 / 2.9 | 9169.9 | 37705.6 / 1.479 | 38422.2 (1.273) | 99.39 |
| `singbox_ebpf_packet_rewrite_direct` | 154.4 | 64.99 | 110.43 | 79.771 | 130407.8 / 2.79 | 8176.5 | 38527.3 / 1.439 | 42219.6 (1.14) | 98.67 |
| `singbox_tun_go_direct` | 197.8 | 62.86 | 88.37 | 76.105 | 118477.5 / 2.98 | 5761.5 | 42558.6 / 1.133 | 35642.3 (0.832) | 88.37 |
| `honk_vless_tls` | 118.6 | 58.47 | 58.88 | 18.716 | 87436.1 / 3.73 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 158.6 | 67.03 | 105.05 | 16.046 | 85051.6 / 3.55 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 158.3 | 65.11 | 101.36 | 15.673 | 80248.6 / 3.83 | - | - | - | - |
| `honk_ss_aead` | 94.8 | 48.29 | 49.1 | 19.656 | 87156.0 / 3.44 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 157.6 | 66.02 | 82.43 | 17.333 | 84960.8 / 3.5 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 129.9 | 62.23 | 79.8 | 17.01 | 80752.4 / 3.74 | - | - | - | - |
| `honk_snell_v6` | 93.6 | 49.91 | 50.29 | 17.573 | 57976.7 / 4.83 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 142.8 | 67.8 | 81.77 | 13.545 | 55458.1 / 5.75 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 130.9 | 64.4 | 79.35 | 13.213 | 54169.4 / 5.59 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +63.5% (honk better) | +69.3% (honk better) | -54.6% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +51.4% (honk better) | +62.4% (honk better) | -56.7% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +58.7% (honk better) | +78.8% (honk better) | -45.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +16.6% (honk better) | +2.8% (honk better) | -44.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +19.4% (honk better) | +9.0% (honk better) | -41.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +13.4% (honk better) | +2.6% (honk better) | -40.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +15.6% (honk better) | +7.9% (honk better) | -38.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +29.7% (honk better) | +4.5% (honk better) | -38.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +33.0% (honk better) | +7.0% (honk better) | -36.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 151
  bar [120.763, 73.853, 79.771, 76.105, 18.716, 16.046, 15.673, 19.656, 17.333, 17.01, 17.573, 13.545, 13.213]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 138
  bar [47.85, 105.34, 110.43, 88.37, 58.88, 105.05, 101.36, 49.1, 82.43, 79.8, 50.29, 81.77, 79.35]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 254195
  bar [211829.2, 125106.1, 130407.8, 118477.5, 87436.1, 85051.6, 80248.6, 87156.0, 84960.8, 80752.4, 57976.7, 55458.1, 54169.4]
```
