# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.53 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 106.7 | 42.84 | 44.46 | 122.358 | 217289.5 / 2.74 | 27521.6 | 52871.8 / 0.949 | 49739.2 (0.968) | 35.55 |
| `singbox_ebpf_socket_assign_direct` | 154.6 | 63.33 | 103.79 | 63.163 | 127396.8 / 2.87 | 7538.3 | 38080.0 / 1.457 | 38415.1 (1.219) | 92.55 |
| `singbox_ebpf_packet_rewrite_direct` | 142.1 | 62.99 | 109.36 | 66.139 | 133019.9 / 2.7 | 8451.8 | 37742.8 / 1.463 | 43505.5 (1.117) | 97.62 |
| `singbox_tun_go_direct` | 195.2 | 61.2 | 86.55 | 63.649 | 120597.9 / 2.9 | 6198.1 | 42100.3 / 1.142 | 35725.3 (0.811) | 86.55 |
| `honk_vless_tls` | 95.9 | 46.45 | 58.51 | 19.461 | 81927.7 / 3.81 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 155.6 | 65.16 | 101.09 | 17.769 | 80555.8 / 3.97 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 142.3 | 62.71 | 102.14 | 16.931 | 77057.3 / 4.09 | - | - | - | - |
| `honk_ss_aead` | 108.6 | 44.81 | 53.87 | 19.289 | 81467.8 / 3.53 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 167.3 | 64.65 | 82.1 | 17.436 | 81234.9 / 3.78 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 137.7 | 62.19 | 78.61 | 17.291 | 77157.3 / 3.92 | - | - | - | - |
| `honk_snell_v6` | 103.9 | 46.13 | 51.95 | 15.318 | 54613.8 / 5.42 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 155.1 | 64.02 | 79.34 | 11.367 | 53636.1 / 6.14 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 125.4 | 62.69 | 77.56 | 11.034 | 51368.7 / 6.36 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +93.7% (honk better) | +70.6% (honk better) | -57.2% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +85.0% (honk better) | +63.4% (honk better) | -59.3% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +92.2% (honk better) | +80.2% (honk better) | -48.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +9.5% (honk better) | +1.7% (honk better) | -42.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.9% (honk better) | +6.3% (honk better) | -42.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +10.6% (honk better) | +0.3% (honk better) | -34.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +11.6% (honk better) | +5.6% (honk better) | -31.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +34.8% (honk better) | +1.8% (honk better) | -34.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +38.8% (honk better) | +6.3% (honk better) | -33.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 153
  bar [122.358, 63.163, 66.139, 63.649, 19.461, 17.769, 16.931, 19.289, 17.436, 17.291, 15.318, 11.367, 11.034]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 136
  bar [44.46, 103.79, 109.36, 86.55, 58.51, 101.09, 102.14, 53.87, 82.1, 78.61, 51.95, 79.34, 77.56]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 260747
  bar [217289.5, 127396.8, 133019.9, 120597.9, 81927.7, 80555.8, 77057.3, 81467.8, 81234.9, 77157.3, 54613.8, 53636.1, 51368.7]
```
