# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.53 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 93.2 | 42.68 | 44.6 | 126.402 | 218029.8 / 3.02 | 24736.1 | 52641.8 / 0.929 | 50290.4 (0.962) | 39.5 |
| `singbox_ebpf_socket_assign_direct` | 151.1 | 66.77 | 108.33 | 77.002 | 130386.4 / 2.72 | 7503.8 | 38097.7 / 1.4 | 39677.8 (1.15) | 97.86 |
| `singbox_ebpf_packet_rewrite_direct` | 151.3 | 64.61 | 111.84 | 75.667 | 131848.1 / 2.78 | 8170.7 | 37555.3 / 1.432 | 44407.4 (1.097) | 99.01 |
| `singbox_tun_go_direct` | 207.7 | 63.2 | 90.05 | 73.864 | 120399.2 / 2.89 | 6023.9 | 42335.4 / 1.131 | 35952.7 (0.786) | 90.05 |
| `honk_vless_tls` | 117.3 | 47.07 | 58.28 | 24.611 | 90274.8 / 3.17 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 153.4 | 67.12 | 103.54 | 21.371 | 88266.9 / 3.38 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 126.5 | 64.37 | 100.96 | 21.351 | 83391.2 / 3.65 | - | - | - | - |
| `honk_ss_aead` | 102.6 | 44.85 | 52.3 | 27.116 | 89913.1 / 3.08 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 150.9 | 66.6 | 83.96 | 21.608 | 88552.8 / 3.33 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 123.7 | 64.0 | 81.61 | 21.766 | 83762.8 / 3.56 | - | - | - | - |
| `honk_snell_v6` | 84.8 | 46.45 | 53.55 | 23.262 | 63826.6 / 4.22 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 151.0 | 66.58 | 81.2 | 16.174 | 61849.3 / 5.11 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 124.7 | 63.92 | 77.89 | 16.066 | 59322.3 / 5.32 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +64.2% (honk better) | +67.2% (honk better) | -58.8% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +67.1% (honk better) | +65.4% (honk better) | -60.1% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +71.1% (honk better) | +81.1% (honk better) | -50.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +15.2% (honk better) | +2.3% (honk better) | -43.7% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +15.3% (honk better) | +8.3% (honk better) | -42.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +25.5% (honk better) | +1.5% (honk better) | -37.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +24.6% (honk better) | +7.3% (honk better) | -35.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +43.8% (honk better) | +3.2% (honk better) | -34.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +44.8% (honk better) | +7.6% (honk better) | -31.2% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 159
  bar [126.402, 77.002, 75.667, 73.864, 24.611, 21.371, 21.351, 27.116, 21.608, 21.766, 23.262, 16.174, 16.066]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 139
  bar [44.6, 108.33, 111.84, 90.05, 58.28, 103.54, 100.96, 52.3, 83.96, 81.61, 53.55, 81.2, 77.89]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 261635
  bar [218029.8, 130386.4, 131848.1, 120399.2, 90274.8, 88266.9, 83391.2, 89913.1, 88552.8, 83762.8, 63826.6, 61849.3, 59322.3]
```
