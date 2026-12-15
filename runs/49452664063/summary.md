# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.67 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_hy2` | 102.2 | 47.77 | 76.47 | 3.901 | 7.017 | 126.1 | 79561.7 / 3.19 | 15600.7 | - | - | - | - |
| `honk_shoes_hy2` | 108.4 | 54.18 | 54.18 | 3.859 | 5.968 | 126.1 | 80846.5 / 3.12 | 14743.1 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | - | - | - |
| **VLESS+Vision** | - | - | - |
| **SS AEAD** | - | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | - | - | - |
| **Hysteria2** | 3.90G / 79.6k / 76.5M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Hysteria2** | 3.901 | 3.859 | +1.1% | 7.017 | 5.968 | +17.6% | 79561.7 | 80846.5 | -1.6% | 15600.7 | 14743.1 | +5.8% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 5
  bar [3.901, 3.859]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [76.47, 54.18]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 97015
  bar [79561.7, 80846.5]
```
