# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.45 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 104.4 | 42.16 | 42.63 | 124.303 | 218160.9 / 2.69 | 25262.9 | 52710.9 / 0.94 | 51159.6 (0.968) | 39.32 |
| `singbox_ebpf_socket_assign_direct` | 158.7 | 63.66 | 104.67 | 62.397 | 128067.1 / 2.77 | 7329.4 | 39350.2 / 1.446 | 37863.3 (1.25) | 97.6 |
| `singbox_ebpf_packet_rewrite_direct` | 145.3 | 62.7 | 105.23 | 63.654 | 130951.0 / 2.75 | 8402.3 | 38389.8 / 1.46 | 42915.1 (1.133) | 105.17 |
| `singbox_tun_go_direct` | 177.0 | 60.94 | 87.43 | 61.155 | 118726.2 / 2.94 | 5660.7 | 42296.7 / 1.162 | 35141.9 (0.885) | 87.43 |
| `honk_vless_tls` | 114.8 | 46.24 | 56.97 | 19.247 | 76855.5 / 3.89 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 147.1 | 65.85 | 103.78 | 17.345 | 80448.6 / 3.87 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 142.0 | 62.15 | 98.28 | 16.609 | 75818.8 / 4.05 | - | - | - | - |
| `honk_ss_aead` | 95.0 | 44.73 | 50.44 | 19.057 | 80349.5 / 3.58 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 170.3 | 64.95 | 82.48 | 16.61 | 79454.0 / 3.85 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 143.3 | 61.47 | 79.54 | 16.201 | 75406.0 / 4.01 | - | - | - | - |
| `honk_snell_v6` | 110.6 | 45.87 | 53.45 | 14.82 | 53873.4 / 5.49 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 160.5 | 64.03 | 79.27 | 11.02 | 52744.4 / 6.12 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 134.9 | 63.12 | 77.91 | 10.694 | 50306.0 / 6.42 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +99.2% (honk better) | +70.3% (honk better) | -59.3% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +95.3% (honk better) | +66.6% (honk better) | -59.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +103.3% (honk better) | +83.8% (honk better) | -51.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +11.0% (honk better) | -4.5% (sing-box better) | -45.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +15.9% (honk better) | +1.4% (honk better) | -42.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +14.7% (honk better) | +1.1% (honk better) | -38.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +17.6% (honk better) | +6.6% (honk better) | -36.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +34.5% (honk better) | +2.1% (honk better) | -32.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +38.6% (honk better) | +7.1% (honk better) | -31.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 156
  bar [124.303, 62.397, 63.654, 61.155, 19.247, 17.345, 16.609, 19.057, 16.61, 16.201, 14.82, 11.02, 10.694]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 131
  bar [42.63, 104.67, 105.23, 87.43, 56.97, 103.78, 98.28, 50.44, 82.48, 79.54, 53.45, 79.27, 77.91]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 261793
  bar [218160.9, 128067.1, 130951.0, 118726.2, 76855.5, 80448.6, 75818.8, 80349.5, 79454.0, 75406.0, 53873.4, 52744.4, 50306.0]
```
