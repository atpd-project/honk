# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `27.17 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_snell_v6` | 86.3 | 47.58 | 52.91 | 21.878 | 146.8 | 64488.4 / 4.12 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 147.5 | 65.65 | 86.3 | 15.718 | 177.8 | 59960.8 / 5.25 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 188.8 | 63.1 | 77.48 | 15.457 | 177.3 | 57025.9 / 5.42 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 24.2 | 19.37 | 23.87 | 21.603 | 155.8 | 60744.3 / 4.59 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.6 | 20.8 | 58.02 | 14.494 | 182.4 | 56711.1 / 4.87 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | - | - | - | - | - |
| **VLESS+TLS** | - | - | - | - | - |
| **VLESS+Vision** | - | - | - | - | - |
| **SS AEAD** | - | - | - | - | - |
| **SS-2022** | - | - | - | - | - |
| **Snell v6** | 21.88G / 64.5k / 52.9M | 15.72G / 60.0k / 86.3M | 15.46G / 57.0k / 77.5M | 21.60G / 60.7k / 23.9M | 14.49G / 56.7k / 58.0M |
| **Hysteria2** | - | - | - | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Snell v6 (honk eBPF vs sing-box eBPF) | +39.2% (honk better) | +7.6% (honk better) | -38.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +41.5% (honk better) | +13.1% (honk better) | -31.7% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | +1.3% (honk better) | +6.2% (honk better) | +121.7% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +50.9% (honk better) | +13.7% (honk better) | -8.8% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6"]
  y-axis "Gbps" 0 --> 28
  bar [21.878, 15.718, 15.457, 21.603, 14.494]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6"]
  y-axis "MiB" 0 --> 107
  bar [52.91, 86.3, 77.48, 23.87, 58.02]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6"]
  y-axis "Req/sec" 0 --> 77386
  bar [64488.4, 59960.8, 57025.9, 60744.3, 56711.1]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1, `ns_upstream.Tcp.RetransSegs` 6 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5192, `ns_proxy.Tcp.RetransSegs` 1355, `ns_upstream.Tcp.RetransSegs` 13 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 2 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5942, `ns_proxy.Tcp.RetransSegs` 286, `ns_upstream.Tcp.RetransSegs` 29 |
| `singbox_tun_go_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 10 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3562, `ns_proxy.Tcp.RetransSegs` 241, `ns_upstream.Tcp.RetransSegs` 30 |
| `concord_tproxy_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 16 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5540, `ns_proxy.Tcp.RetransSegs` 639, `ns_upstream.Tcp.RetransSegs` 15 |
| `concord_tun_system_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 103, `ns_upstream.Tcp.RetransSegs` 2 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4029, `ns_proxy.Tcp.RetransSegs` 131, `ns_upstream.Tcp.RetransSegs` 45 |
