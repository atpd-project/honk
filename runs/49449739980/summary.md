# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.67 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_hy2` | 110.7 | 41.54 | 72.31 | 3.524 | 6.243 | 125.7 | 75660.7 / 3.35 | 14639.9 | - | - | - | - |
| `honk_shoes_hy2` | 120.3 | 41.77 | 55.13 | 3.256 | 5.52 | 124.7 | 76859.6 / 3.27 | 13617.0 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | - | - | - |
| **VLESS+Vision** | - | - | - |
| **SS AEAD** | - | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | - | - | - |
| **Hysteria2** | 3.52G / 75.7k / 72.3M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Hysteria2** | 3.524 | 3.256 | +8.2% | 6.243 | 5.520 | +13.1% | 75660.7 | 76859.6 | -1.6% | 14639.9 | 13617.0 | +7.5% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 5
  bar [3.524, 3.256]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [72.31, 55.13]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 92231
  bar [75660.7, 76859.6]
```
