# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.41 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-0a65327`)
- **Kernel**: `7.0.0-1020-azure` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 149.8 | 42.26 | 42.72 | 63.877 | 70409.4 / 4.89 | 20042.6 | 18334.2 / 2.61 | 21394.5 (1.594) | 35.22 |
| `singbox_ebpf_socket_assign_direct` | 251.2 | 65.55 | 102.11 | 46.448 | 50207.7 / 6.2 | 6849.9 | 16130.7 / 3.128 | 16092.5 (1.985) | 101.39 |
| `singbox_ebpf_packet_rewrite_direct` | 263.8 | 64.77 | 106.81 | 48.584 | 51213.8 / 6.18 | 6500.6 | 15959.5 / 3.226 | 17249.5 (1.894) | 100.15 |
| `singbox_tun_go_direct` | 250.5 | 62.84 | 90.38 | 44.715 | 45743.4 / 6.94 | 4656.5 | 20068.1 / 2.754 | 14425.8 (1.313) | 90.38 |
| `honk_vless_tls` | 142.3 | 45.95 | 55.78 | 9.531 | 31060.3 / 9.03 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 256.1 | 66.39 | 106.98 | 9.537 | 32589.9 / 8.86 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 160.3 | 63.51 | 101.66 | 9.619 | 30812.2 / 9.35 | - | - | - | - |
| `honk_ss_aead` | 148.1 | 44.91 | 51.62 | 9.094 | 32948.7 / 8.03 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 250.8 | 65.97 | 81.85 | 8.229 | 33038.5 / 8.22 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 137.8 | 62.8 | 79.39 | 8.898 | 30955.8 / 8.82 | - | - | - | - |
| `honk_snell_v6` | 146.6 | 46.05 | 54.31 | 6.908 | 26442.1 / 10.46 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 248.6 | 67.06 | 81.02 | 5.94 | 25957.7 / 11.28 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 140.4 | 63.6 | 78.48 | 5.914 | 24186.7 / 12.32 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +37.5% (honk better) | +40.2% (honk better) | -58.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +31.5% (honk better) | +37.5% (honk better) | -60.0% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +42.9% (honk better) | +53.9% (honk better) | -52.7% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | -0.1% (sing-box better) | -4.7% (sing-box better) | -47.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | -0.9% (sing-box better) | +0.8% (honk better) | -45.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +10.5% (honk better) | -0.3% (sing-box better) | -36.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +2.2% (honk better) | +6.4% (honk better) | -35.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +16.3% (honk better) | +1.9% (honk better) | -33.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +16.8% (honk better) | +9.3% (honk better) | -30.8% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 80
  bar [63.877, 46.448, 48.584, 44.715, 9.531, 9.537, 9.619, 9.094, 8.229, 8.898, 6.908, 5.94, 5.914]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 133
  bar [42.72, 102.11, 106.81, 90.38, 55.78, 106.98, 101.66, 51.62, 81.85, 79.39, 54.31, 81.02, 78.48]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 84491
  bar [70409.4, 50207.7, 51213.8, 45743.4, 31060.3, 32589.9, 30812.2, 32948.7, 33038.5, 30955.8, 26442.1, 25957.7, 24186.7]
```
