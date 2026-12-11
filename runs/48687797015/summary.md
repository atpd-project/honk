# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `30.37 MiB` | **sing-box binary**: `84.12 MiB` (`sing-box version testing-ebpf-4e265d1`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 95.4 | 42.58 | 43.85 | 122.078 | 216225.1 / 2.68 | 28574.7 | 50382.7 / 0.991 | 48956.4 (1.021) | 35.85 |
| `singbox_ebpf_socket_assign_direct` | 154.3 | 65.78 | 105.66 | 73.296 | 126106.9 / 2.87 | 7865.5 | 37914.7 / 1.483 | 38376.8 (1.237) | 98.96 |
| `singbox_ebpf_packet_rewrite_direct` | 138.9 | 64.81 | 109.68 | 73.872 | 128898.6 / 2.8 | 7946.1 | 37272.3 / 1.482 | 42820.4 (1.182) | 98.99 |
| `singbox_tun_go_direct` | 199.5 | 63.27 | 89.22 | 71.709 | 116938.1 / 3.04 | 5826.1 | 41337.6 / 1.182 | 34949.3 (0.841) | 89.22 |
| `honk_vless_tls` | 122.8 | 46.17 | 65.5 | 18.101 | 86744.6 / 3.86 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 142.5 | 66.83 | 104.44 | 16.287 | 85410.8 / 3.59 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 128.3 | 63.62 | 100.24 | 15.873 | 81542.5 / 3.71 | - | - | - | - |
| `honk_ss_aead` | 91.3 | 44.87 | 58.79 | 21.436 | 87713.1 / 3.35 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 153.7 | 65.8 | 82.8 | 17.835 | 86035.6 / 3.51 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 112.5 | 62.57 | 81.81 | 17.425 | 80323.7 / 3.83 | - | - | - | - |
| `honk_snell_v6` | 95.5 | 45.74 | 61.05 | 18.045 | 57560.0 / 5.0 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 154.9 | 66.26 | 80.75 | 13.722 | 56558.4 / 5.47 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 144.8 | 64.2 | 78.84 | 13.331 | 54666.0 / 5.6 | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +66.6% (honk better) | +71.5% (honk better) | -58.5% (honk better) |
| Direct (honk eBPF vs sing-box eBPF packet_rewrite) | +65.3% (honk better) | +67.7% (honk better) | -60.0% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +70.2% (honk better) | +84.9% (honk better) | -50.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +11.1% (honk better) | +1.6% (honk better) | -37.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +14.0% (honk better) | +6.4% (honk better) | -34.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +20.2% (honk better) | +1.9% (honk better) | -29.0% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +23.0% (honk better) | +9.2% (honk better) | -28.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +31.5% (honk better) | +1.8% (honk better) | -24.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +35.4% (honk better) | +5.3% (honk better) | -22.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Gbps" 0 --> 153
  bar [122.078, 73.296, 73.872, 71.709, 18.101, 16.287, 15.873, 21.436, 17.835, 17.425, 18.045, 13.722, 13.331]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "MiB" 0 --> 137
  bar [43.85, 105.66, 109.68, 89.22, 65.5, 104.44, 100.24, 58.79, 82.8, 81.81, 61.05, 80.75, 78.84]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb pkt direct", "sb tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "honk ss", "sb ebpf ss", "sb tun ss", "honk snell6", "sb ebpf snell6", "sb tun snell6"]
  y-axis "Req/sec" 0 --> 259470
  bar [216225.1, 126106.9, 128898.6, 116938.1, 86744.6, 85410.8, 81542.5, 87713.1, 86035.6, 80323.7, 57560.0, 56558.4, 54666.0]
```
