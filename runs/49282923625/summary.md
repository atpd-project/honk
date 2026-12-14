# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.63 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_vless_tls` | 103.7 | 42.45 | 47.35 | 20.241 | 20.363 | 105.8 | 82847.3 / 3.42 | 2814.0 | - | - | - | - |
| `honk_shoes_vless_tls` | 111.9 | 50.44 | 54.18 | 23.105 | 26.588 | 109.7 | 85453.4 / 3.53 | 2535.3 | - | - | - | - |
| `honk_vless_vision` | 87.9 | 48.56 | 60.08 | 19.553 | 19.342 | 131.1 | 78177.0 / 3.51 | 2952.8 | - | - | - | - |
| `honk_shoes_vless_vision` | 90.7 | 55.24 | 62.29 | 21.419 | 21.255 | 142.5 | 82039.0 / 3.32 | 2522.6 | - | - | - | - |
| `honk_ss_aead` | 86.6 | 46.2 | 50.09 | 23.125 | 20.235 | 141.0 | 85895.4 / 3.26 | 3090.7 | - | - | - | - |
| `honk_shoes_ss_aead` | 89.0 | 48.05 | 51.25 | 25.239 | 19.577 | 145.3 | 86218.7 / 3.25 | 3095.1 | - | - | - | - |
| `honk_snell_v6` | 89.7 | 46.92 | 50.08 | 21.312 | 14.709 | 163.1 | 63433.5 / 4.23 | 3263.3 | - | - | - | - |
| `honk_shoes_snell_v6` | 87.8 | 41.06 | 45.84 | 20.954 | 12.824 | 154.8 | 61020.6 / 4.33 | 1518.9 | - | - | - | - |
| `honk_hy2` | 88.4 | 47.15 | 64.66 | 3.368 | 4.584 | 109.0 | 74260.7 / 3.41 | 13034.5 | - | - | - | - |
| `honk_shoes_hy2` | 95.5 | 48.31 | 53.64 | 3.795 | 5.459 | 125.0 | 76572.6 / 3.3 | 13605.1 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | 20.24G / 82.8k / 47.4M | - | - |
| **VLESS+Vision** | 19.55G / 78.2k / 60.1M | - | - |
| **SS AEAD** | 23.12G / 85.9k / 50.1M | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | 21.31G / 63.4k / 50.1M | - | - |
| **Hysteria2** | 3.37G / 74.3k / 64.7M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 20.241 | 23.105 | -12.4% | 20.363 | 26.588 | -23.4% | 82847.3 | 85453.4 | -3.0% | 2814.0 | 2535.3 | +11.0% |
| **VLESS+Vision** | 19.553 | 21.419 | -8.7% | 19.342 | 21.255 | -9.0% | 78177.0 | 82039.0 | -4.7% | 2952.8 | 2522.6 | +17.1% |
| **SS AEAD** | 23.125 | 25.239 | -8.4% | 20.235 | 19.577 | +3.4% | 85895.4 | 86218.7 | -0.4% | 3090.7 | 3095.1 | -0.1% |
| **Snell v6** | 21.312 | 20.954 | +1.7% | 14.709 | 12.824 | +14.7% | 63433.5 | 61020.6 | +4.0% | 3263.3 | 1518.9 | +114.8% |
| **Hysteria2** | 3.368 | 3.795 | -11.3% | 4.584 | 5.459 | -16.0% | 74260.7 | 76572.6 | -3.0% | 13034.5 | 13605.1 | -4.2% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 32
  bar [20.241, 23.105, 19.553, 21.419, 23.125, 25.239, 21.312, 20.954, 3.368, 3.795]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [47.35, 54.18, 60.08, 62.29, 50.09, 51.25, 50.08, 45.84, 64.66, 53.64]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 103462
  bar [82847.3, 85453.4, 78177.0, 82039.0, 85895.4, 86218.7, 63433.5, 61020.6, 74260.7, 76572.6]
```
