# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.51 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 98.4 | 42.29 | 44.16 | 120.884 | 212798.7 / 3.08 | 31241.1 | 50267.2 / 0.973 | 48047.4 (1.004) | 35.34 |
| `singbox_ebpf_socket_assign_direct` | 156.3 | 64.08 | 107.32 | 63.163 | 126265.3 / 2.83 | 7702.1 | 37102.9 / 1.479 | 37505.3 (1.201) | 93.9 |
| `singbox_ebpf_packet_rewrite_direct` | 141.8 | 62.45 | 110.24 | 63.319 | 128875.3 / 2.76 | 7958.2 | 37026.9 / 1.495 | 41644.6 (1.139) | 99.51 |
| `singbox_tun_go_direct` | 175.2 | 61.28 | 85.71 | 60.133 | 116366.2 / 2.99 | 6119.2 | 41125.2 / 1.187 | 34925.0 (0.831) | 85.71 |
| `honk_vless_tls` | 105.2 | 46.21 | 57.95 | 18.771 | 79294.5 / 3.84 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 159.6 | 65.38 | 102.44 | 17.141 | 78182.8 / 4.03 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 131.0 | 62.47 | 104.3 | 16.872 | 75044.9 / 4.23 | - | - | - | - |
| `honk_ss_aead` | 105.2 | 44.54 | 52.02 | 19.549 | 79163.0 / 3.6 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 157.0 | 63.69 | 81.39 | 17.265 | 79533.6 / 3.84 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 125.5 | 60.66 | 79.63 | 16.734 | 74719.1 / 4.04 | - | - | - | - |
| `honk_snell_v6` | 92.2 | 45.61 | 53.22 | 15.225 | 53579.8 / 5.49 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 157.1 | 64.58 | 79.24 | 11.141 | 52609.4 / 6.28 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 143.6 | 62.11 | 77.43 | 10.868 | 50300.7 / 6.42 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +91.4% (honk better) | +68.5% (honk better) | -58.9% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +90.9% (honk better) | +65.1% (honk better) | -59.9% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +101.0% (honk better) | +82.9% (honk better) | -48.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +9.5% (honk better) | +1.4% (honk better) | -43.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +11.3% (honk better) | +5.7% (honk better) | -44.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +13.2% (honk better) | -0.5% (sing-box better) | -36.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +16.8% (honk better) | +5.9% (honk better) | -34.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +36.7% (honk better) | +1.8% (honk better) | -32.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +40.1% (honk better) | +6.5% (honk better) | -31.3% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 152
  bar [120.884, 63.163, 63.319, 60.133, 18.771, 17.141, 16.872, 19.549, 17.265, 16.734, 15.225, 11.141, 10.868]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 137
  bar [44.16, 107.32, 110.24, 85.71, 57.95, 102.44, 104.3, 52.02, 81.39, 79.63, 53.22, 79.24, 77.43]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 255358
  bar [212798.7, 126265.3, 128875.3, 116366.2, 79294.5, 78182.8, 75044.9, 79163.0, 79533.6, 74719.1, 53579.8, 52609.4, 50300.7]
```
