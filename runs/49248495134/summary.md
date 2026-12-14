# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.63 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_vless_tls` | 89.6 | 49.19 | 51.39 | 19.369 | 22.993 | 98.7 | 81443.1 / 3.37 | 2895.2 | - | - | - | - |
| `honk_shoes_vless_tls` | 106.9 | 41.85 | 53.41 | 22.341 | 24.955 | 110.8 | 85957.7 / 3.43 | 2590.5 | - | - | - | - |
| `honk_vless_vision` | 91.4 | 42.48 | 62.73 | 17.605 | 19.974 | 121.3 | 79143.9 / 3.46 | 2916.1 | - | - | - | - |
| `honk_shoes_vless_vision` | 88.3 | 42.47 | 60.25 | 21.446 | 21.311 | 141.0 | 82978.6 / 3.43 | 2514.9 | - | - | - | - |
| `honk_ss_aead` | 84.3 | 47.88 | 50.46 | 22.744 | 19.937 | 139.1 | 85143.7 / 3.23 | 3105.5 | - | - | - | - |
| `honk_shoes_ss_aead` | 88.3 | 40.12 | 48.93 | 24.271 | 19.47 | 142.7 | 86684.2 / 3.24 | 3080.2 | - | - | - | - |
| `honk_snell_v6` | 113.5 | 48.13 | 48.98 | 17.476 | 15.323 | 135.9 | 65001.5 / 4.11 | 3293.2 | - | - | - | - |
| `honk_shoes_snell_v6` | 89.8 | 32.31 | 46.08 | 21.589 | 13.272 | 154.3 | 62021.8 / 4.31 | 1531.5 | - | - | - | - |
| `honk_hy2` | 84.2 | 54.96 | 82.06 | 3.194 | 3.572 | 123.6 | 78139.2 / 3.17 | 14388.1 | - | - | - | - |
| `honk_shoes_hy2` | 87.2 | 48.42 | 58.59 | 3.869 | 5.674 | 124.1 | 79391.3 / 3.13 | 14507.7 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | 19.37G / 81.4k / 51.4M | - | - |
| **VLESS+Vision** | 17.61G / 79.1k / 62.7M | - | - |
| **SS AEAD** | 22.74G / 85.1k / 50.5M | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | 17.48G / 65.0k / 49.0M | - | - |
| **Hysteria2** | 3.19G / 78.1k / 82.1M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 19.369 | 22.341 | -13.3% | 22.993 | 24.955 | -7.9% | 81443.1 | 85957.7 | -5.3% | 2895.2 | 2590.5 | +11.8% |
| **VLESS+Vision** | 17.605 | 21.446 | -17.9% | 19.974 | 21.311 | -6.3% | 79143.9 | 82978.6 | -4.6% | 2916.1 | 2514.9 | +16.0% |
| **SS AEAD** | 22.744 | 24.271 | -6.3% | 19.937 | 19.470 | +2.4% | 85143.7 | 86684.2 | -1.8% | 3105.5 | 3080.2 | +0.8% |
| **Snell v6** | 17.476 | 21.589 | -19.1% | 15.323 | 13.272 | +15.5% | 65001.5 | 62021.8 | +4.8% | 3293.2 | 1531.5 | +115.0% |
| **Hysteria2** | 3.194 | 3.869 | -17.4% | 3.572 | 5.674 | -37.0% | 78139.2 | 79391.3 | -1.6% | 14388.1 | 14507.7 | -0.8% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 31
  bar [19.369, 22.341, 17.605, 21.446, 22.744, 24.271, 17.476, 21.589, 3.194, 3.869]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 102
  bar [51.39, 53.41, 62.73, 60.25, 50.46, 48.93, 48.98, 46.08, 82.06, 58.59]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 104021
  bar [81443.1, 85957.7, 79143.9, 82978.6, 85143.7, 86684.2, 65001.5, 62021.8, 78139.2, 79391.3]
```
