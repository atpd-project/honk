# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.64 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `8s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box) + shoes`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_hy2` | 100.5 | 55.64 | 70.16 | 3.704 | 4.579 | 110.0 | 77453.0 / 3.25 | 13615.9 | - | - | - | - |
| `honk_shoes_hy2` | 101.7 | 48.22 | 59.07 | 4.4 | 5.562 | 125.5 | 78947.7 / 3.19 | 13520.7 | - | - | - | - |
| `singbox_ebpf_hy2` | 155.1 | 68.29 | 113.07 | 3.629 | 3.631 | 140.7 | 68189.4 / 3.92 | 12963.6 | - | - | - | - |
| `singbox_tun_go_hy2` | 209.9 | 65.04 | 99.81 | 3.627 | 3.613 | 143.1 | 66405.0 / 3.94 | 7226.3 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | - | - | - |
| **VLESS+Vision** | - | - | - |
| **SS AEAD** | - | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | - | - | - |
| **Hysteria2** | 3.70G / 77.5k / 70.2M | 3.63G / 68.2k / 113.1M | 3.63G / 66.4k / 99.8M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Hysteria2 (honk eBPF vs sing-box eBPF) | +2.1% (honk better) | +13.6% (honk better) | -37.9% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +2.1% (honk better) | +16.6% (honk better) | -29.7% (honk better) |

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Hysteria2** | 3.704 | 4.400 | -15.8% | 4.579 | 5.562 | -17.7% | 77453.0 | 78947.7 | -1.9% | 13615.9 | 13520.7 | +0.7% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 6
  bar [3.704, 4.4, 3.629, 3.627]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 141
  bar [70.16, 59.07, 113.07, 99.81]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 94737
  bar [77453.0, 78947.7, 68189.4, 66405.0]
```
