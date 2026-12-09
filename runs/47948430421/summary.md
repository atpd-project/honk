# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `33.93 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-0a65327`)
- **Kernel**: `7.0.0-1020-azure` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 105.5 | 43.12 | 44.75 | 108.376 | 138336.3 / 3.41 | 19922.3 | 32194.1 / 1.512 | 60432.2 (0.781) | 36.4 |
| `singbox_ebpf_socket_assign_direct` | 199.0 | 66.01 | 104.42 | 74.705 | 86977.2 / 3.81 | 7321.6 | 38573.6 / 1.642 | 31261.3 (1.463) | 98.52 |
| `singbox_ebpf_packet_rewrite_direct` | 198.3 | 64.72 | 108.54 | 74.797 | 91298.6 / 3.73 | 7114.6 | 37022.8 / 1.732 | 38884.7 (1.276) | 102.08 |
| `singbox_tun_go_direct` | 176.5 | 63.5 | 88.03 | 72.02 | 83049.8 / 4.13 | 5636.1 | 45970.5 / 1.243 | 38426.8 (0.675) | 88.03 |
| `honk_vless_tls` | 109.5 | 48.43 | 58.55 | 17.588 | 55204.4 / 5.03 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 193.4 | 66.95 | 101.63 | 16.204 | 59432.5 / 5.14 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 127.5 | 63.12 | 103.7 | 16.381 | 56654.5 / 5.32 | - | - | - | - |
| `honk_ss_aead` | 99.0 | 46.32 | 53.21 | 16.863 | 60462.8 / 4.68 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 173.7 | 65.4 | 83.92 | 13.502 | 57953.3 / 5.04 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 133.0 | 63.68 | 81.6 | 14.585 | 55971.0 / 5.18 | - | - | - | - |
| `honk_snell_v6` | 131.9 | 46.51 | 55.13 | 12.873 | 48449.8 / 6.13 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 191.8 | 66.39 | 81.39 | 10.039 | 44148.7 / 7.4 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 104.1 | 63.95 | 78.89 | 9.67 | 43451.6 / 7.06 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +45.1% (honk better) | +59.0% (honk better) | -57.1% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +44.9% (honk better) | +51.5% (honk better) | -58.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +50.5% (honk better) | +66.6% (honk better) | -49.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +8.5% (honk better) | -7.1% (sing-box better) | -42.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +7.4% (honk better) | -2.6% (sing-box better) | -43.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +24.9% (honk better) | +4.3% (honk better) | -36.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +15.6% (honk better) | +8.0% (honk better) | -34.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +28.2% (honk better) | +9.7% (honk better) | -32.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +33.1% (honk better) | +11.5% (honk better) | -30.1% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 136
  bar [108.376, 74.705, 74.797, 72.02, 17.588, 16.204, 16.381, 16.863, 13.502, 14.585, 12.873, 10.039, 9.67]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 135
  bar [44.75, 104.42, 108.54, 88.03, 58.55, 101.63, 103.7, 53.21, 83.92, 81.6, 55.13, 81.39, 78.89]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 166003
  bar [138336.3, 86977.2, 91298.6, 83049.8, 55204.4, 59432.5, 56654.5, 60462.8, 57953.3, 55971.0, 48449.8, 44148.7, 43451.6]
```
