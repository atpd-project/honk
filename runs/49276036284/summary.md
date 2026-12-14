# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.63 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_vless_tls` | 90.2 | 48.63 | 53.24 | 12.962 | 23.834 | 94.2 | 81245.1 / 3.37 | 2816.4 | - | - | - | - |
| `honk_shoes_vless_tls` | 109.8 | 47.68 | 55.02 | 22.114 | 25.543 | 109.4 | 84656.8 / 3.53 | 2599.7 | - | - | - | - |
| `honk_vless_vision` | 94.5 | 48.36 | 58.97 | 19.611 | 19.978 | 133.6 | 78144.0 / 3.54 | 2985.0 | - | - | - | - |
| `honk_shoes_vless_vision` | 91.0 | 49.09 | 61.02 | 20.047 | 20.297 | 143.9 | 82716.5 / 3.45 | 2545.4 | - | - | - | - |
| `honk_ss_aead` | 90.0 | 45.13 | 47.76 | 22.26 | 19.544 | 141.5 | 84634.2 / 3.28 | 3152.7 | - | - | - | - |
| `honk_shoes_ss_aead` | 90.5 | 54.78 | 54.78 | 24.348 | 18.93 | 143.0 | 86756.8 / 3.25 | 3047.5 | - | - | - | - |
| `honk_snell_v6` | 92.1 | 47.71 | 48.89 | 17.211 | 14.906 | 135.9 | 64365.1 / 4.21 | 3334.9 | - | - | - | - |
| `honk_shoes_snell_v6` | 101.1 | 53.74 | 56.61 | 21.849 | 13.127 | 154.1 | 62694.5 / 4.26 | 1515.2 | - | - | - | - |
| `honk_hy2` | 102.6 | 48.3 | 71.02 | 3.197 | 3.562 | 124.0 | 78375.8 / 3.22 | 14739.2 | - | - | - | - |
| `honk_shoes_hy2` | 85.8 | 55.38 | 55.38 | 3.372 | 5.738 | 124.0 | 79552.3 / 3.18 | 14487.1 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | 12.96G / 81.2k / 53.2M | - | - |
| **VLESS+Vision** | 19.61G / 78.1k / 59.0M | - | - |
| **SS AEAD** | 22.26G / 84.6k / 47.8M | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | 17.21G / 64.4k / 48.9M | - | - |
| **Hysteria2** | 3.20G / 78.4k / 71.0M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 12.962 | 22.114 | -41.4% | 23.834 | 25.543 | -6.7% | 81245.1 | 84656.8 | -4.0% | 2816.4 | 2599.7 | +8.3% |
| **VLESS+Vision** | 19.611 | 20.047 | -2.2% | 19.978 | 20.297 | -1.6% | 78144.0 | 82716.5 | -5.5% | 2985.0 | 2545.4 | +17.3% |
| **SS AEAD** | 22.260 | 24.348 | -8.6% | 19.544 | 18.930 | +3.2% | 84634.2 | 86756.8 | -2.4% | 3152.7 | 3047.5 | +3.5% |
| **Snell v6** | 17.211 | 21.849 | -21.2% | 14.906 | 13.127 | +13.6% | 64365.1 | 62694.5 | +2.7% | 3334.9 | 1515.2 | +120.1% |
| **Hysteria2** | 3.197 | 3.372 | -5.2% | 3.562 | 5.738 | -37.9% | 78375.8 | 79552.3 | -1.5% | 14739.2 | 14487.1 | +1.7% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 31
  bar [12.962, 22.114, 19.611, 20.047, 22.26, 24.348, 17.211, 21.849, 3.197, 3.372]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [53.24, 55.02, 58.97, 61.02, 47.76, 54.78, 48.89, 56.61, 71.02, 55.38]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 104108
  bar [81245.1, 84656.8, 78144.0, 82716.5, 84634.2, 86756.8, 64365.1, 62694.5, 78375.8, 79552.3]
```
