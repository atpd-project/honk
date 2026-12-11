# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.46 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 101.2 | 44.83 | 44.83 | 133.45 | 188110.1 / 2.88 | 27501.9 | 57693.5 / 0.817 | 72177.0 (0.706) | 36.41 |
| `singbox_ebpf_socket_assign_direct` | 150.4 | 64.98 | 116.1 | 65.142 | 121964.9 / 2.89 | 7468.4 | 72051.7 / 0.993 | 37105.8 (1.083) | 104.59 |
| `singbox_ebpf_packet_rewrite_direct` | 135.5 | 63.44 | 121.92 | 65.482 | 123800.7 / 2.86 | 8394.1 | 75321.4 / 1.002 | 41381.2 (0.988) | 109.07 |
| `singbox_tun_go_direct` | 204.1 | 61.69 | 86.08 | 62.051 | 112638.9 / 2.94 | 5951.0 | 69498.7 / 1.155 | 35528.0 (0.851) | 86.08 |
| `honk_vless_tls` | 113.2 | 59.01 | 59.14 | 20.857 | 85277.9 / 3.45 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 150.5 | 66.04 | 109.37 | 18.374 | 83686.2 / 3.49 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 135.7 | 62.7 | 100.5 | 18.467 | 79771.0 / 3.68 | - | - | - | - |
| `honk_vless_vision` | 79.6 | 44.36 | 50.46 | 20.334 | 81210.5 / 3.4 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 134.7 | 66.88 | 115.22 | 18.53 | 83701.6 / 3.51 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 134.4 | 63.44 | 101.6 | 18.129 | 79054.9 / 3.75 | - | - | - | - |
| `honk_ss_aead` | 89.5 | 44.14 | 47.54 | 24.053 | 86817.8 / 3.23 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 148.5 | 65.69 | 88.46 | 19.95 | 83307.1 / 3.49 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 146.6 | 62.26 | 80.05 | 19.235 | 80012.4 / 3.6 | - | - | - | - |
| `honk_snell_v6` | 84.4 | 48.97 | 50.17 | 19.405 | 57544.3 / 4.63 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 150.5 | 65.41 | 85.69 | 15.176 | 57235.2 / 5.32 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 124.5 | 61.96 | 76.77 | 14.885 | 55005.4 / 5.59 | - | - | - | - |
| `honk_hy2` | 91.0 | 50.59 | 50.59 | 3.406 | 77554.7 / 3.3 | - | - | - | - |
| `singbox_ebpf_hy2` | 152.6 | 68.08 | 111.06 | 2.485 | 74206.9 / 3.52 | - | - | - | - |
| `singbox_tun_go_hy2` | 122.2 | 65.27 | 100.58 | 3.665 | 71105.4 / 3.7 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +104.9% (honk better) | +54.2% (honk better) | -61.4% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +103.8% (honk better) | +51.9% (honk better) | -63.2% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +115.1% (honk better) | +67.0% (honk better) | -47.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +13.5% (honk better) | +1.9% (honk better) | -45.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +12.9% (honk better) | +6.9% (honk better) | -41.2% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +9.7% (honk better) | -3.0% (sing-box better) | -56.2% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +12.2% (honk better) | +2.7% (honk better) | -50.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +20.6% (honk better) | +4.2% (honk better) | -46.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +25.0% (honk better) | +8.5% (honk better) | -40.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +27.9% (honk better) | +0.5% (honk better) | -41.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +30.4% (honk better) | +4.6% (honk better) | -34.6% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +37.1% (honk better) | +4.5% (honk better) | -54.4% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | -7.1% (sing-box better) | +9.1% (honk better) | -49.7% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 167
  bar [133.45, 65.142, 65.482, 62.051, 20.857, 18.374, 18.467, 20.334, 18.53, 18.129, 24.053, 19.95, 19.235, 19.405, 15.176, 14.885, 3.406, 2.485, 3.665]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 152
  bar [44.83, 116.1, 121.92, 86.08, 59.14, 109.37, 100.5, 50.46, 115.22, 101.6, 47.54, 88.46, 80.05, 50.17, 85.69, 76.77, 50.59, 111.06, 100.58]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 225732
  bar [188110.1, 121964.9, 123800.7, 112638.9, 85277.9, 83686.2, 79771.0, 81210.5, 83701.6, 79054.9, 86817.8, 83307.1, 80012.4, 57544.3, 57235.2, 55005.4, 77554.7, 74206.9, 71105.4]
```
