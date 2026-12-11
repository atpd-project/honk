# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.38 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 98.8 | 36.63 | 42.18 | 121.242 | 214184.6 / 2.76 | 27547.9 | 52171.0 / 0.961 | 50268.9 (0.965) | 37.36 |
| `singbox_ebpf_socket_assign_direct` | 145.3 | 65.13 | 106.46 | 70.812 | 126081.0 / 2.94 | 8239.0 | 38362.3 / 1.487 | 37763.5 (1.24) | 99.01 |
| `singbox_ebpf_packet_rewrite_direct` | 145.4 | 65.45 | 110.46 | 70.452 | 130280.5 / 2.71 | 7832.5 | 37580.8 / 1.483 | 42135.4 (1.135) | 99.8 |
| `singbox_tun_go_direct` | 176.7 | 63.75 | 89.33 | 68.008 | 116155.1 / 3.09 | 5617.8 | 40997.6 / 1.183 | 34761.4 (0.845) | 89.33 |
| `honk_vless_tls` | 106.3 | 49.86 | 55.41 | 17.748 | 86515.9 / 3.91 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 161.4 | 67.65 | 104.17 | 16.122 | 85643.7 / 3.56 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 129.9 | 64.37 | 98.48 | 15.537 | 80442.8 / 3.81 | - | - | - | - |
| `honk_ss_aead` | 93.3 | 47.83 | 51.73 | 20.066 | 87146.3 / 3.36 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 160.3 | 66.34 | 84.29 | 17.322 | 85581.6 / 3.5 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 146.2 | 63.62 | 80.59 | 16.934 | 80402.9 / 3.74 | - | - | - | - |
| `honk_snell_v6` | 92.9 | 50.02 | 55.61 | 17.24 | 57697.2 / 4.85 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 161.4 | 66.52 | 81.49 | 13.528 | 56680.6 / 5.42 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 130.4 | 64.58 | 79.98 | 13.27 | 54467.4 / 5.6 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +71.2% (honk better) | +69.9% (honk better) | -60.4% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +72.1% (honk better) | +64.4% (honk better) | -61.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +78.3% (honk better) | +84.4% (honk better) | -52.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +10.1% (honk better) | +1.0% (honk better) | -46.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.2% (honk better) | +7.5% (honk better) | -43.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +15.8% (honk better) | +1.8% (honk better) | -38.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +18.5% (honk better) | +8.4% (honk better) | -35.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +27.4% (honk better) | +1.8% (honk better) | -31.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +29.9% (honk better) | +5.9% (honk better) | -30.5% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 152
  bar [121.242, 70.812, 70.452, 68.008, 17.748, 16.122, 15.537, 20.066, 17.322, 16.934, 17.24, 13.528, 13.27]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 138
  bar [42.18, 106.46, 110.46, 89.33, 55.41, 104.17, 98.48, 51.73, 84.29, 80.59, 55.61, 81.49, 79.98]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 257021
  bar [214184.6, 126081.0, 130280.5, 116155.1, 86515.9, 85643.7, 80442.8, 87146.3, 85581.6, 80402.9, 57697.2, 56680.6, 54467.4]
```
