# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.63 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_vless_tls` | 99.6 | 47.04 | 51.61 | 19.056 | 23.284 | 99.9 | 80608.4 / 3.42 | 2902.7 | - | - | - | - |
| `honk_shoes_vless_tls` | 114.2 | 49.48 | 55.1 | 21.578 | 24.117 | 111.3 | 82511.7 / 3.5 | 2531.6 | - | - | - | - |
| `honk_vless_vision` | 93.3 | 42.01 | 60.03 | 16.968 | 19.249 | 120.7 | 76693.1 / 3.49 | 2878.7 | - | - | - | - |
| `honk_shoes_vless_vision` | 95.1 | 55.96 | 60.88 | 19.882 | 20.166 | 140.5 | 81018.0 / 3.47 | 2545.7 | - | - | - | - |
| `honk_ss_aead` | 102.5 | 53.5 | 53.5 | 20.972 | 18.894 | 139.9 | 82648.1 / 3.31 | 3202.2 | - | - | - | - |
| `honk_shoes_ss_aead` | 89.4 | 40.3 | 46.74 | 23.319 | 18.167 | 143.4 | 84571.1 / 3.27 | 3052.5 | - | - | - | - |
| `honk_snell_v6` | 104.9 | 46.82 | 49.39 | 20.498 | 14.28 | 162.6 | 62646.7 / 4.3 | 3376.8 | - | - | - | - |
| `honk_shoes_snell_v6` | 104.6 | 47.43 | 49.12 | 19.939 | 12.473 | 154.3 | 60541.2 / 4.38 | 1524.1 | - | - | - | - |
| `honk_hy2` | 88.6 | 54.37 | 74.96 | 3.151 | 5.363 | 120.2 | 75979.9 / 3.3 | 14288.8 | - | - | - | - |
| `honk_shoes_hy2` | 93.5 | 41.6 | 48.39 | 3.529 | 5.608 | 124.6 | 77773.9 / 3.21 | 14061.6 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | 19.06G / 80.6k / 51.6M | - | - |
| **VLESS+Vision** | 16.97G / 76.7k / 60.0M | - | - |
| **SS AEAD** | 20.97G / 82.6k / 53.5M | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | 20.50G / 62.6k / 49.4M | - | - |
| **Hysteria2** | 3.15G / 76.0k / 75.0M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 19.056 | 21.578 | -11.7% | 23.284 | 24.117 | -3.5% | 80608.4 | 82511.7 | -2.3% | 2902.7 | 2531.6 | +14.7% |
| **VLESS+Vision** | 16.968 | 19.882 | -14.7% | 19.249 | 20.166 | -4.5% | 76693.1 | 81018.0 | -5.3% | 2878.7 | 2545.7 | +13.1% |
| **SS AEAD** | 20.972 | 23.319 | -10.1% | 18.894 | 18.167 | +4.0% | 82648.1 | 84571.1 | -2.3% | 3202.2 | 3052.5 | +4.9% |
| **Snell v6** | 20.498 | 19.939 | +2.8% | 14.280 | 12.473 | +14.5% | 62646.7 | 60541.2 | +3.5% | 3376.8 | 1524.1 | +121.6% |
| **Hysteria2** | 3.151 | 3.529 | -10.7% | 5.363 | 5.608 | -4.4% | 75979.9 | 77773.9 | -2.3% | 14288.8 | 14061.6 | +1.6% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 30
  bar [19.056, 21.578, 16.968, 19.882, 20.972, 23.319, 20.498, 19.939, 3.151, 3.529]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [51.61, 55.1, 60.03, 60.88, 53.5, 46.74, 49.39, 49.12, 74.96, 48.39]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 101485
  bar [80608.4, 82511.7, 76693.1, 81018.0, 82648.1, 84571.1, 62646.7, 60541.2, 75979.9, 77773.9]
```
